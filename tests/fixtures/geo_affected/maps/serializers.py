from rest_framework import serializers

from .models import Landcover


class LandcoverSerializer(serializers.ModelSerializer):
    class Meta:
        model = Landcover
        fields = "__all__"
