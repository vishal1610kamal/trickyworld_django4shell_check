DJANGO_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.gis",
]
LOCAL_APPS = ["maps", "shop"]
INSTALLED_APPS = DJANGO_APPS + LOCAL_APPS
INSTALLED_APPS += ["rest_framework"]

MIDDLEWARE = [
    "django.middleware.cache.UpdateCacheMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.cache.FetchFromCacheMiddleware",
]
