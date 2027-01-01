from django.http import HttpResponseForbidden


def authentication_decorator(view):
    def inner(request, *args, **kwargs):
        if not request.COOKIES.get("user"):
            return HttpResponseForbidden()
        return view(request, *args, **kwargs)
    return inner


def staff_only(view):
    return view
