from django.contrib import admin
from django.contrib.gis import admin as gis_admin

from .models import Elevation, Landcover, Profile, Restaurant, SatelliteTile

admin.site.register(Elevation)
admin.site.register([Profile, Restaurant])


@admin.register(Landcover)
class LandcoverAdmin(gis_admin.GISModelAdmin):
    list_display = ("title",)


@admin.register(SatelliteTile)
class SatelliteTileAdmin(admin.ModelAdmin):
    fields = ("captured",)
