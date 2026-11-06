"""
Compare One-Time File rows against what is actually in MEDIA_ROOT/otf/.

Shared by the cleanup loop (retries deletes) and the health check (surfaces
anything the retry could not fix). A burned row keeps its file path in the DB,
so "burned but still on disk" is detectable after the fact.
"""

import os
import time
from datetime import timedelta

from django.conf import settings

# Files with no DB row younger than this are left alone: an upload may be
# mid-flight (file written, row not yet committed).
ORPHAN_GRACE_SECONDS = 3600
# The cleanup loop runs every 5 minutes; give it two passes before we call an
# expired-but-unburned file overdue.
OVERDUE_GRACE = timedelta(minutes=15)


def otf_dir():
    return os.path.join(settings.MEDIA_ROOT, 'otf')


def scan():
    """Return dict with 'leaks', 'orphans', 'overdue' (lists of absolute paths / rows)."""
    from django.utils import timezone
    from .models import OneTimeFile

    root = otf_dir()
    result = {'leaks': [], 'orphans': [], 'overdue': []}

    try:
        entries = [e for e in os.scandir(root) if e.is_file(follow_symlinks=False)]
    except FileNotFoundError:
        entries = []

    on_disk = {f'otf/{e.name}': e for e in entries}
    rows = {o.file.name: o for o in OneTimeFile.objects.filter(file__in=list(on_disk))}

    now = time.time()
    for name, entry in on_disk.items():
        row = rows.get(name)
        if row is None:
            try:
                age = now - entry.stat(follow_symlinks=False).st_mtime
            except FileNotFoundError:
                continue
            if age > ORPHAN_GRACE_SECONDS:
                result['orphans'].append(entry.path)
        elif row.burned:
            result['leaks'].append(entry.path)

    cutoff = timezone.now() - OVERDUE_GRACE
    result['overdue'] = list(OneTimeFile.objects.filter(burned=False, expires_at__lte=cutoff))
    return result


def retry_leaked_deletes():
    """Delete files whose rows are already burned. Returns paths that still failed."""
    import logging
    log = logging.getLogger(__name__)
    still_there = []
    for path in scan()['leaks']:
        try:
            os.remove(path)
            log.warning('OTF cleanup: removed leftover burned file %s', path)
        except FileNotFoundError:
            pass
        except Exception:
            log.exception('OTF cleanup: could not remove burned file %s', path)
            still_there.append(path)
    return still_there
