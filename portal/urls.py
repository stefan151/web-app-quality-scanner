from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("register/", views.register, name="register"),
    path("activate/<int:user_id>/<str:token>/", views.activate, name="activate"),
    path("login/", views.sign_in, name="login"),
    path("password/reset/", views.reset_request, name="reset_request"),
    path("password/reset/<int:user_id>/<str:token>/", views.reset_confirm, name="reset_confirm"),
    path("logout/", views.sign_out, name="logout"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("domains/add/", views.add_domain, name="add_domain"),
    path("domains/<int:domain_id>/verify/", views.verify, name="verify"),
    path("domains/<int:domain_id>/audit/", views.request_audit, name="request_audit"),
    path("audits/<uuid:job_id>/", views.job_detail, name="job"),
    path("audits/<uuid:job_id>/download/<str:kind>/", views.report_download, name="report_download"),
]
