from django.contrib import admin
from .models import ExtDynLists, InboxEntry, Favorite, ActivityLog, AppSettings, ShortenedURL, WhitelistedIP, OneTimeFile

admin.site.register(ExtDynLists)
admin.site.register(InboxEntry)
admin.site.register(Favorite)
admin.site.register(ActivityLog)
admin.site.register(AppSettings)
admin.site.register(ShortenedURL)
admin.site.register(WhitelistedIP)


@admin.register(OneTimeFile)
class OneTimeFileAdmin(admin.ModelAdmin):
    """Read-only: uploads must go through store_upload() so they are encrypted.

    An add/change form here would write plaintext straight into media/otf/.
    """
    list_display = ('original_filename', 'mode', 'uploaded_by', 'created_at', 'expires_at', 'burned')
    exclude = ('file_key',)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
