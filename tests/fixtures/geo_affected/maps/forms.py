from django import forms

from .models import Elevation


class ElevationForm(forms.ModelForm):
    class Meta:
        model = Elevation
        fields = "__all__"
