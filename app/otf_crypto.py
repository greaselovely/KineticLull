"""
Per-file encryption for One-Time Files (crypto-shredding).

Every OTF gets its own random 256-bit key. The file on disk is ciphertext; the
key lives only in the DB row (itself wrapped with the SECRET_KEY-derived Fernet
key via EncryptedCharField). Burning a file erases the key, so any copy of the
ciphertext that survives the unlink (SSD remapping, VM snapshots, filesystem
journals, a stray backup) is unreadable.

On-disk format (STREAM construction, AES-256-GCM):

    MAGIC (6 bytes) | NONCE_PREFIX (7 bytes) | chunk_0 | chunk_1 | ... | chunk_n

Each chunk is AES-GCM(key, nonce, plaintext_chunk, aad=MAGIC) where
    nonce = NONCE_PREFIX (7) | chunk index, big-endian (4) | final flag (1)
Plaintext chunks are CHUNK_SIZE bytes except the last, which may be shorter
(or empty, for an empty file). The index stops reordering and the final flag
stops truncation: removing trailing chunks makes decryption fail.
"""

import base64
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.core.files.base import File

MAGIC = b'KLOTF\x01'
NONCE_PREFIX_LEN = 7
HEADER_LEN = len(MAGIC) + NONCE_PREFIX_LEN
CHUNK_SIZE = 1024 * 1024
TAG_LEN = 16
CT_CHUNK_SIZE = CHUNK_SIZE + TAG_LEN
MAX_CHUNKS = 2 ** 32


class DecryptionError(Exception):
    """Ciphertext is corrupt, truncated, or the key is wrong / destroyed."""


def new_key() -> str:
    """Fresh random key, base64 text so it fits an EncryptedCharField."""
    return base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode()


def _aes(key_b64: str) -> AESGCM:
    try:
        raw = base64.urlsafe_b64decode(key_b64.encode())
    except Exception as e:
        raise DecryptionError('malformed key') from e
    if len(raw) != 32:
        raise DecryptionError('malformed key')
    return AESGCM(raw)


def _nonce(prefix: bytes, index: int, final: bool) -> bytes:
    if index >= MAX_CHUNKS:
        raise ValueError('file too large for OTF encryption format')
    return prefix + struct.pack('>I', index) + (b'\x01' if final else b'\x00')


def _rechunk(chunks, size):
    """Re-slice an iterable of bytes into exact `size` pieces (last may be short)."""
    buf = bytearray()
    for piece in chunks:
        buf += piece
        while len(buf) >= size:
            yield bytes(buf[:size])
            del buf[:size]
    yield bytes(buf)


def encrypt_chunks(key_b64: str, plaintext_chunks):
    """Yield the encrypted file (header, then ciphertext chunks)."""
    aes = _aes(key_b64)
    prefix = os.urandom(NONCE_PREFIX_LEN)
    yield MAGIC + prefix

    pieces = _rechunk(plaintext_chunks, CHUNK_SIZE)
    current = next(pieces)
    index = 0
    for nxt in pieces:
        # `current` is full-size and something follows it. A trailing empty
        # piece (input was an exact multiple of CHUNK_SIZE) still counts as the
        # final chunk, which keeps the format unambiguous.
        yield aes.encrypt(_nonce(prefix, index, False), current, MAGIC)
        current = nxt
        index += 1
    yield aes.encrypt(_nonce(prefix, index, True), current, MAGIC)


def is_encrypted_file(fileobj) -> bool:
    """True when the stored file starts with the OTF magic header."""
    fileobj.seek(0)
    head = fileobj.read(len(MAGIC))
    fileobj.seek(0)
    return head == MAGIC


def decrypt_file(key_b64: str, fileobj) -> bytes:
    """Decrypt a whole stored file into memory. Raises DecryptionError."""
    if not key_b64:
        raise DecryptionError('key destroyed')
    aes = _aes(key_b64)
    fileobj.seek(0)
    header = fileobj.read(HEADER_LEN)
    if len(header) != HEADER_LEN or header[:len(MAGIC)] != MAGIC:
        raise DecryptionError('not an encrypted OTF file')
    prefix = header[len(MAGIC):]

    out = bytearray()
    index = 0
    current = fileobj.read(CT_CHUNK_SIZE)
    while True:
        nxt = fileobj.read(CT_CHUNK_SIZE)
        final = not nxt
        if len(current) < TAG_LEN:
            raise DecryptionError('truncated chunk')
        try:
            out += aes.decrypt(_nonce(prefix, index, final), current, MAGIC)
        except InvalidTag as e:
            raise DecryptionError(f'authentication failed at chunk {index}') from e
        if final:
            return bytes(out)
        current = nxt
        index += 1


class EncryptingFile(File):
    """File wrapper whose chunks() yields ciphertext.

    FileSystemStorage._save() writes whatever chunks() yields, so plaintext
    never touches MEDIA_ROOT. It has no temporary_file_path(), so storage
    cannot shortcut by moving the upload's temp file into place.
    """

    def __init__(self, source, key_b64, name):
        super().__init__(None, name=name)
        self._source = source
        self._key = key_b64

    def chunks(self, chunk_size=None):
        if hasattr(self._source, 'seek'):
            self._source.seek(0)
        return encrypt_chunks(self._key, self._source.chunks(CHUNK_SIZE))

    def __bool__(self):
        return True

    def open(self, mode=None):
        return self

    def close(self):
        pass
