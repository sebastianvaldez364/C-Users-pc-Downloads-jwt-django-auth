import json

from django.conf import settings
from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.validators import UnicodeUsernameValidator
from django.core.exceptions import ValidationError
from django.db import IntegrityError
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from .jwt_utils import create_access_token

User = get_user_model()


def _json_body(request):
    """Devuelve el cuerpo JSON como dict, o None si no es un objeto JSON válido."""
    try:
        data = json.loads(request.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _error(message, status, **extra):
    return JsonResponse({"error": message, **extra}, status=status)


# La API se consume con tokens (Postman), sin cookies de sesión, por eso estas dos
# rutas públicas se eximen de CSRF.
@csrf_exempt
@require_POST
def register(request):
    data = _json_body(request)
    if data is None:
        return _error("El cuerpo debe ser un objeto JSON.", 400)

    username = data.get("username")
    password = data.get("password")

    missing = [
        name for name, value in (("username", username), ("password", password))
        if not isinstance(value, str) or not value.strip()
    ]
    if missing:
        return _error("Campos obligatorios ausentes o inválidos.", 400, fields=missing)

    username = username.strip()
    if len(username) > 150:
        return _error("El username no puede superar 150 caracteres.", 400)
    try:
        UnicodeUsernameValidator()(username)
        validate_password(password, user=User(username=username))
    except ValidationError as exc:
        return _error("Datos no válidos.", 400, details=exc.messages)

    if User.objects.filter(username__iexact=username).exists():
        return _error("El username ya está registrado.", 409)

    try:
        user = User.objects.create_user(username=username, password=password)
    except IntegrityError:  # carrera entre dos registros simultáneos
        return _error("El username ya está registrado.", 409)

    return JsonResponse(
        {"message": "Usuario registrado correctamente.",
         "user": {"id": user.pk, "username": user.username}},
        status=201,
    )


@csrf_exempt
@require_POST
def login(request):
    data = _json_body(request)
    if data is None:
        return _error("El cuerpo debe ser un objeto JSON.", 400)

    username = data.get("username")
    password = data.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        return _error("Se requieren username y password.", 400)

    user = authenticate(request, username=username.strip(), password=password)
    if user is None:
        response = _error("Credenciales incorrectas.", 401)
        response["WWW-Authenticate"] = 'Bearer realm="api"'
        return response

    return JsonResponse({
        "access_token": create_access_token(user),
        "token_type": "Bearer",
        "expires_in": settings.JWT_ACCESS_TTL_SECONDS,
    })


@require_GET
def profile(request):
    """Ruta protegida: el middleware ya validó el JWT y asignó request.user."""
    user = request.user
    if not user.is_authenticated:  # defensa adicional si el middleware no está activo
        return _error("Autenticación requerida.", 401)
    return JsonResponse({
        "id": user.pk,
        "username": user.username,
        "date_joined": user.date_joined.isoformat(),
    })
