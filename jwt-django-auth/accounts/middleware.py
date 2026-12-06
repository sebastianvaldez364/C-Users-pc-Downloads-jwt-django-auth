"""Middleware que valida el JWT en las rutas protegidas."""
import jwt
from django.conf import settings
from django.contrib.auth import get_user_model
from django.http import JsonResponse

from .jwt_utils import decode_access_token


def _unauthorized(message):
    response = JsonResponse({"error": message}, status=401)
    response["WWW-Authenticate"] = 'Bearer realm="api"'
    return response


class JWTAuthenticationMiddleware:
    """Exige `Authorization: Bearer <jwt>` solo en settings.JWT_PROTECTED_PREFIXES.

    Registro e inicio de sesión no están protegidos, así que se usan antes de
    tener un token. Si el token es válido, `request.user` queda con el usuario
    autenticado y la solicitud continúa hacia la vista.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not self._is_protected(request.path_info):
            return self.get_response(request)

        header = request.META.get("HTTP_AUTHORIZATION", "")
        if not header:
            return _unauthorized("Falta el encabezado Authorization.")

        parts = header.split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return _unauthorized("Formato esperado: Authorization: Bearer <token>.")

        try:
            payload = decode_access_token(parts[1])
        except jwt.ExpiredSignatureError:
            return _unauthorized("El token ha vencido.")
        except jwt.InvalidTokenError:
            return _unauthorized("Token inválido.")

        user = self._get_user(payload["sub"])
        if user is None:
            return _unauthorized("El usuario del token no es válido.")

        request.user = user
        request.jwt_payload = payload
        return self.get_response(request)

    @staticmethod
    def _is_protected(path):
        return any(path.startswith(prefix) for prefix in settings.JWT_PROTECTED_PREFIXES)

    @staticmethod
    def _get_user(sub):
        User = get_user_model()
        try:
            return User.objects.filter(pk=sub, is_active=True).first()
        except (ValueError, TypeError):
            return None
