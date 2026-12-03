from django.contrib.gis.db import models
from django.contrib.gis.db.models import RasterField as Raster


class Elevation(models.Model):
    name = models.CharField(max_length=100)
    rast = models.RasterField(srid=4326)


class Landcover(models.Model):
    title = models.CharField(max_length=100)
    grid = Raster()


class BaseTile(models.Model):
    tile = models.RasterField()

    class Meta:
        abstract = True


class SatelliteTile(BaseTile):
    captured = models.DateField()


class Place(models.Model):
    name = models.CharField(max_length=50)


class Restaurant(Place):
    serves_pizza = models.BooleanField(default=False)


class Profile(models.Model):
    user = models.OneToOneField("auth.User", primary_key=True, on_delete=models.CASCADE)
