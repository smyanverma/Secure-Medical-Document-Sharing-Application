from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from access_control.models import ClinicalDocument, CustomUser, SecurityAuditLog


@admin.register(CustomUser)
class CustomUserAdmin(UserAdmin):
    fieldsets = UserAdmin.fieldsets + (
        (
            "Hospital Identity",
            {
                "fields": ("hospital_role", "is_approved_by_admin"),
            },
        ),
    )
    list_display = (
        "username",
        "email",
        "hospital_role",
        "is_approved_by_admin",
        "is_staff",
        "is_active",
    )
    list_filter = ("hospital_role", "is_approved_by_admin", "is_staff", "is_active")


@admin.register(ClinicalDocument)
class ClinicalDocumentAdmin(admin.ModelAdmin):
    list_display = (
        "title",
        "document_type",
        "required_access_level",
        "uploaded_by",
    )
    list_filter = ("document_type", "required_access_level")
    search_fields = ("title",)
    readonly_fields = ("encrypted_payload",)


@admin.register(SecurityAuditLog)
class SecurityAuditLogAdmin(admin.ModelAdmin):
    list_display = (
        "timestamp",
        "action_performed",
        "user",
        "document_id_ref",
    )
    list_filter = ("action_performed",)
    readonly_fields = (
        "user",
        "action_performed",
        "document_id_ref",
        "timestamp",
    )
