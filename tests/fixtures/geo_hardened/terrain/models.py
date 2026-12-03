from django.contrib.gis.db import models


class Dem(models.Model):
    name = models.CharField(max_length=80)
    rast = models.RasterField(editable=False)
