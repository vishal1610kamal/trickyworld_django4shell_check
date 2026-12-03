from django.contrib import admin

from .models import Dem


@admin.register(Dem)
class DemAdmin(admin.ModelAdmin):
    readonly_fields = ["rast"]
