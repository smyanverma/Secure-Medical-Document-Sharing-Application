from rest_framework import serializers

from access_control.crypto_utils import decrypt_data
from access_control.models import ClinicalDocument, CustomUser


class CustomUserSerializer(serializers.HyperlinkedModelSerializer):
    class Meta:
        model = CustomUser
        fields = [
            "url",
            "id",
            "username",
            "email",
            "hospital_role",
            "is_approved_by_admin",
        ]
        read_only_fields = ["is_approved_by_admin"]


class ClinicalDocumentSerializer(serializers.HyperlinkedModelSerializer):
    content = serializers.CharField(write_only=True)
    decrypted_content = serializers.CharField(read_only=True, required=False)
    uploaded_by = serializers.HyperlinkedRelatedField(
        view_name="customuser-detail",
        read_only=True,
    )

    class Meta:
        model = ClinicalDocument
        fields = [
            "url",
            "id",
            "title",
            "document_type",
            "content",
            "decrypted_content",
            "uploaded_by",
            "required_access_level",
        ]
        read_only_fields = ["required_access_level", "uploaded_by"]

    def create(self, validated_data):
        plaintext_content = validated_data.pop("content")
        document = ClinicalDocument(**validated_data)
        document.set_plaintext_payload(plaintext_content)
        document.assign_required_access_level_from_document_type()
        document.save()
        return document

    def to_representation(self, instance):
        representation = super().to_representation(instance)
        request = self.context.get("request")
        if request is not None and request.method == "GET":
            representation["decrypted_content"] = decrypt_data(instance.encrypted_payload)
        else:
            representation.pop("decrypted_content", None)
        return representation
