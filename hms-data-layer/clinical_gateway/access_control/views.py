from rest_framework import permissions, status, viewsets
from rest_framework.authtoken.models import Token
from rest_framework.authtoken.views import ObtainAuthToken
from rest_framework.response import Response

from access_control.models import ClinicalDocument, CustomUser, SecurityAuditLog
from access_control.serializers import ClinicalDocumentSerializer, CustomUserSerializer


def record_security_audit(user, action_performed, document_id_ref=None):
    SecurityAuditLog.objects.create(
        user=user if user and user.is_authenticated else None,
        action_performed=action_performed,
        document_id_ref=document_id_ref,
    )


class IsApprovedAndAuthorized(permissions.BasePermission):
    ROLE_TO_DOCUMENT_TYPE = {
        "CLINICIAN": "PATIENT_RECORD",
        "TECHNICIAN": "LAB_REPORT",
        "ADMIN_STAFF": "MEDICINE_STOCK",
    }

    def _user_is_approved(self, user):
        return user.is_authenticated and user.is_approved_by_admin

    def _role_aligns_with_document(self, user, document):
        return user.hospital_role == document.required_access_level

    def _role_aligns_with_document_type(self, user, document_type):
        expected_document_type = self.ROLE_TO_DOCUMENT_TYPE.get(user.hospital_role)
        return expected_document_type == document_type

    def has_permission(self, request, view):
        user = request.user
        action = request.method.lower()
        view_action = getattr(view, "action", None)

        if not user.is_authenticated:
            record_security_audit(
                user=None,
                action_performed="ILLEGAL_ACCESS_BLOCKED",
            )
            return False

        if not user.is_approved_by_admin:
            record_security_audit(
                user=user,
                action_performed="ILLEGAL_ACCESS_BLOCKED",
            )
            return False

        if view_action == "create" or (view_action is None and action == "post"):
            document_type = request.data.get("document_type")
            if document_type and not self._role_aligns_with_document_type(user, document_type):
                record_security_audit(
                    user=user,
                    action_performed="ILLEGAL_ACCESS_BLOCKED",
                )
                return False
            record_security_audit(
                user=user,
                action_performed="DOCUMENT_UPLOAD_ATTEMPT",
            )
            return True

        if view_action in ("list", "retrieve") or action in ("get", "head", "options"):
            record_security_audit(
                user=user,
                action_performed="DOCUMENT_ACCESS_ATTEMPT",
            )
            return True

        record_security_audit(
            user=user,
            action_performed="DOCUMENT_ACCESS_ATTEMPT",
        )
        return True

    def has_object_permission(self, request, view, obj):
        user = request.user

        if not self._user_is_approved(user):
            record_security_audit(
                user=user,
                action_performed="ILLEGAL_ACCESS_BLOCKED",
                document_id_ref=obj.pk,
            )
            return False

        if not self._role_aligns_with_document(user, obj):
            record_security_audit(
                user=user,
                action_performed="ILLEGAL_ACCESS_BLOCKED",
                document_id_ref=obj.pk,
            )
            return False

        if request.method in permissions.SAFE_METHODS:
            record_security_audit(
                user=user,
                action_performed="DOCUMENT_ACCESS_SUCCESS",
                document_id_ref=obj.pk,
            )
        else:
            record_security_audit(
                user=user,
                action_performed="DOCUMENT_MUTATION_SUCCESS",
                document_id_ref=obj.pk,
            )
        return True


class IsManuallyApproved(permissions.BasePermission):
    def has_permission(self, request, view):
        user = request.user

        if not user.is_authenticated:
            record_security_audit(
                user=None,
                action_performed="ILLEGAL_ACCESS_BLOCKED",
            )
            return False

        if not user.is_approved_by_admin:
            record_security_audit(
                user=user,
                action_performed="ILLEGAL_ACCESS_BLOCKED",
            )
            return False

        record_security_audit(
            user=user,
            action_performed="USER_DIRECTORY_ACCESS_ATTEMPT",
        )
        return True


class CustomAuthTokenView(ObtainAuthToken):
    def post(self, request, *args, **kwargs):
        username = request.data.get("username")
        password = request.data.get("password")

        if not username or not password:
            record_security_audit(
                user=None,
                action_performed="USER_LOGIN_ATTEMPT",
            )
            return Response(
                {"detail": "Username and password are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            user = CustomUser.objects.get(username=username)
        except CustomUser.DoesNotExist:
            record_security_audit(
                user=None,
                action_performed="USER_LOGIN_ATTEMPT",
            )
            return Response(
                {"detail": "Unable to log in with provided credentials."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if not user.check_password(password):
            record_security_audit(
                user=user,
                action_performed="USER_LOGIN_ATTEMPT",
            )
            return Response(
                {"detail": "Unable to log in with provided credentials."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if not user.is_approved_by_admin:
            record_security_audit(
                user=user,
                action_performed="USER_LOGIN_ATTEMPT",
            )
            return Response(
                {"detail": "Your profile is pending manual administrative authorization."},
                status=status.HTTP_403_FORBIDDEN,
            )

        token, _created = Token.objects.get_or_create(user=user)
        record_security_audit(
            user=user,
            action_performed="USER_LOGIN_SUCCESS",
        )
        return Response({"token": token.key})


class CustomUserViewSet(viewsets.ModelViewSet):
    queryset = CustomUser.objects.all()
    serializer_class = CustomUserSerializer
    permission_classes = [permissions.IsAuthenticated, IsManuallyApproved]

    def get_queryset(self):
        return CustomUser.objects.all()


class ClinicalDocumentViewSet(viewsets.ModelViewSet):
    queryset = ClinicalDocument.objects.all()
    serializer_class = ClinicalDocumentSerializer
    permission_classes = [permissions.IsAuthenticated, IsApprovedAndAuthorized]

    def get_queryset(self):
        user = self.request.user
        if self.action == "list":
            return ClinicalDocument.objects.filter(required_access_level=user.hospital_role)
        return ClinicalDocument.objects.all()

    def perform_create(self, serializer):
        document = serializer.save(uploaded_by=self.request.user)
        record_security_audit(
            user=self.request.user,
            action_performed="DOCUMENT_UPLOAD_SUCCESS",
            document_id_ref=document.pk,
        )
