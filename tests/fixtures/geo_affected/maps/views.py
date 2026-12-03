from django.contrib.gis.gdal import OGRGeometry
from django.db.models import Transform
from django.views.decorators.cache import cache_page
from django.views.generic import CreateView

from .models import Elevation


class UploadElevation(CreateView):
    model = Elevation
    fields = ["name", "rast"]


class BilateralUpper(Transform):
    lookup_name = "up"
    function = "UPPER"
    bilateral = True


@cache_page(60)
def report(request):
    cols = request.GET.getlist("cols")
    rows = Elevation.objects.values(*cols).filter(id__range=request.GET.getlist("ids"))
    return rows


def fix(request, pk):
    obj = Elevation.objects.get(pk=pk)
    obj.rast = request.POST["raster"]
    obj.save()


def to_wkb(text):
    return OGRGeometry(text).wkb
