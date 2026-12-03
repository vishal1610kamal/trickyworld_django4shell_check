from django.contrib.gis.db import models


class A(models.Model):
    rast = models.RasterField()
    name = models.CharField(max_length=10)


class B(models.Model):
    rast = models.RasterField()


class C(models.Model):
    rast = models.RasterField()


class D(models.Model):
    rast = models.RasterField()


class E(models.Model):
    rast = models.RasterField()


class F(models.Model):
    rast = models.RasterField()


class G(models.Model):
    rast = models.RasterField()


class Parent(models.Model):
    name = models.CharField(max_length=10)


class H(models.Model):
    parent = models.ForeignKey(Parent, on_delete=models.CASCADE)
    rast = models.RasterField()


class I(models.Model):
    rast = models.RasterField(editable=True)
