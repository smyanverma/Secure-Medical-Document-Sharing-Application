from django.urls import include, path
from rest_framework.routers import DefaultRouter

from access_control.views import ClinicalDocumentViewSet, CustomAuthTokenView, CustomUserViewSet

router = DefaultRouter()
router.register(r"documents", ClinicalDocumentViewSet, basename="clinicaldocument")
router.register(r"users", CustomUserViewSet, basename="customuser")

urlpatterns = [
    path("auth/token/", CustomAuthTokenView.as_view(), name="api-token-auth"),
    path("", include(router.urls)),
]
