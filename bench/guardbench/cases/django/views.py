from django.contrib.auth.decorators import login_required, permission_required
from django.http import HttpResponse
from django.views import View
from django.views.decorators.csrf import csrf_exempt

from .decorators import authentication_decorator


def index(request):
    return HttpResponse("hello")


@login_required
def profile(request):
    return HttpResponse(request.user)


@permission_required("shop.change_order")
def edit_order(request, pk):
    return HttpResponse(pk)


@csrf_exempt
def webhook(request):
    return HttpResponse("ok")


@authentication_decorator
def transfer(request):
    return HttpResponse("sent")


def report(request):
    return HttpResponse("report")


def staff_report(request):
    return HttpResponse("staff")


def nested(request):
    return HttpResponse("nested")


def late(request):
    return HttpResponse("late")


late = login_required(late)


class Orders(View):
    def get(self, request):
        return HttpResponse("orders")
