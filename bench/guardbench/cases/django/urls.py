from django.contrib.auth.decorators import login_required, user_passes_test
from django.urls import include, path
from django.views.decorators.cache import cache_page

from . import views
from .decorators import staff_only

urlpatterns = [
    path("", views.index, name="index"),
    path("profile/", views.profile, name="login_required"),
    path("orders/<int:pk>/edit/", views.edit_order),
    path("webhook/", views.webhook),
    path("transfer/", views.transfer),
    path("report/", login_required(views.report, login_url="/in")),
    path("staff-report/", user_passes_test(lambda u: u.is_staff)(views.staff_report)),
    path("cached/", cache_page(60)(views.nested)),
    path("staff/", staff_only(views.nested)),
    path("late/", views.late),
    path("orders/", views.Orders.as_view()),
    path("my-orders/", login_required(views.Orders.as_view())),
    path("other/", include("other.urls")),
]
