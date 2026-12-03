import django.contrib.gis.db.models.fields
from django.db import migrations, models


class Migration(migrations.Migration):
    operations = [
        migrations.CreateModel(
            name="Old",
            fields=[("rast", django.contrib.gis.db.models.fields.RasterField(srid=4326))],
        ),
    ]
