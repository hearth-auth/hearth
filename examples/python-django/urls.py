from django.http import JsonResponse
from django.urls import path

from hearth.django import require_permission


def health(request):
    return JsonResponse({"status": "ok"})


def index(request):
    return JsonResponse(
        {"message": "Hearth Django example: call /api/me with a Bearer token"}
    )


def me(request):
    claims = request.hearth_claims
    if claims is None:  # the request has no token
        response = JsonResponse({"error": "unauthorized"}, status=401)
        response["WWW-Authenticate"] = 'Bearer realm="hearth"'
        return response
    return JsonResponse(
        {
            "sub": claims.subject(),
            "roles": claims.get("roles"),
            "groups": claims.get("groups"),
            "permissions": claims.get("permissions"),
        }
    )


@require_permission("hearth.admin")
def admin_only(request):
    return JsonResponse(
        {"message": "Welcome, admin! This endpoint requires hearth.admin."}
    )


urlpatterns = [
    path("health", health),
    path("", index),
    path("api/me", me),
    path("api/admin-only", admin_only),
]
