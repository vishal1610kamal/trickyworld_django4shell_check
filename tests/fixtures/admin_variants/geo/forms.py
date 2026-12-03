from django import forms

from .models import E


class NameOnlyForm(forms.ModelForm):
    class Meta:
        model = E
        fields = ["name"]


class BaseRasterForm(forms.ModelForm):
    class Meta:
        model = E
        exclude = ["name"]


class ChildRasterForm(BaseRasterForm):
    pass
