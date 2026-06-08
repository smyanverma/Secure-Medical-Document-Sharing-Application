from django.contrib.auth.models import AbstractUser
from django.db import models

from access_control.crypto_utils import decrypt_data, encrypt_data


HOSPITAL_ROLE_CHOICES = [
    ("CLINICIAN", "Medical Doctor"),
    ("TECHNICIAN", "Lab/X-Ray Tech"),
    ("ADMIN_STAFF", "Administrative Staff"),
]

DOCUMENT_TYPE_CHOICES = [
    ("PATIENT_RECORD", "Confidential Patient Chart"),
    ("LAB_REPORT", "Diagnostic Lab Output"),
    ("MEDICINE_STOCK", "Pharmacy & Pharmaceutical Inventory"),
]

DOCUMENT_TYPE_TO_ACCESS_LEVEL = {
    "PATIENT_RECORD": "CLINICIAN",
    "LAB_REPORT": "TECHNICIAN",
    "MEDICINE_STOCK": "ADMIN_STAFF",
}


class CustomUser(AbstractUser):
    hospital_role = models.CharField(
        max_length=20,
        choices=HOSPITAL_ROLE_CHOICES,
    )
    is_approved_by_admin = models.BooleanField(default=False)

    def __str__(self):
        return f"{self.username} ({self.hospital_role})"


class ClinicalDocument(models.Model):
    title = models.CharField(max_length=200)
    document_type = models.CharField(
        max_length=20,
        choices=DOCUMENT_TYPE_CHOICES,
    )
    encrypted_payload = models.TextField()
    uploaded_by = models.ForeignKey(
        CustomUser,
        on_delete=models.CASCADE,
        related_name="uploaded_documents",
    )
    required_access_level = models.CharField(
        max_length=20,
        choices=HOSPITAL_ROLE_CHOICES,
    )

    def __str__(self):
        return f"{self.title} [{self.document_type}]"

    def assign_required_access_level_from_document_type(self):
        self.required_access_level = DOCUMENT_TYPE_TO_ACCESS_LEVEL[self.document_type]

    def set_plaintext_payload(self, plain_text: str):
        self._pending_plaintext = plain_text

    @property
    def decrypted_payload(self):
        if not self.encrypted_payload:
            return ""
        return decrypt_data(self.encrypted_payload)

    def save(self, *args, **kwargs):
        pending_plaintext = getattr(self, "_pending_plaintext", None)
        if pending_plaintext is not None:
            self.encrypted_payload = encrypt_data(pending_plaintext)
            del self._pending_plaintext
        if not self.required_access_level and self.document_type:
            self.assign_required_access_level_from_document_type()
        super().save(*args, **kwargs)


class SecurityAuditLog(models.Model):
    user = models.ForeignKey(
        CustomUser,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="security_audit_logs",
    )
    action_performed = models.CharField(max_length=100)
    document_id_ref = models.IntegerField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]

    def __str__(self):
        username = self.user.username if self.user else "anonymous"
        return f"{self.action_performed} by {username} at {self.timestamp}"
