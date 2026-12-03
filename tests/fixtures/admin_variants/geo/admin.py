from django.contrib import admin

from .forms import NameOnlyForm
from .models import A, B, C, D, E, F, G, H, I, Parent


class NamesOnly(admin.ModelAdmin):
    fields = ["name"]


class WithFieldsets(admin.ModelAdmin):
    fieldsets = ((None, {"fields": ("rast",)}),)


class Excluding(admin.ModelAdmin):
    exclude = ("rast",)


class Dynamic(admin.ModelAdmin):
    def get_fields(self, request, obj=None):
        return ["rast"]


class ReadOnlyAdmin(admin.ModelAdmin):
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


class FormAdmin(admin.ModelAdmin):
    form = NameOnlyForm


class HInline(admin.TabularInline):
    model = H


class ParentAdmin(admin.ModelAdmin):
    inlines = [HInline]


class ChildOfNamesOnly(NamesOnly):
    pass


admin.site.register(A, NamesOnly)
admin.site.register(B, WithFieldsets)
admin.site.register(C, Excluding)
admin.site.register(D, Dynamic)
admin.site.register(E, FormAdmin)
admin.site.register(F, ReadOnlyAdmin)
admin.site.register(G, ChildOfNamesOnly)
admin.site.register(Parent, ParentAdmin)
admin.site.register(I)
