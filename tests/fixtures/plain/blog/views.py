from .models import Post


def archive(request):
    return Post.objects.filter(id__range=(1, 10)).values("title", "body").annotate()
