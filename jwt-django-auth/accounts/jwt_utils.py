"""Emisión y validación de tokens JWT de acceso (PyJWT)."""
import datetime

import jwt
from django.conf import settings


def create_access_token(user):
    """Genera un JWT firmado que identifica al usuario e incluye expiración."""
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": str(user.pk),          # identidad (id del usuario)
        "username": user.username,
        "type": "access",
        "iat": now,                   # emitido en
        "exp": now + datetime.timedelta(seconds=settings.JWT_ACCESS_TTL_SECONDS),
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token):
    """Verifica firma y expiración y devuelve el payload.

    Lanza jwt.ExpiredSignatureError si venció y jwt.InvalidTokenError (u otra
    subclase) si la firma, el formato o los campos requeridos no son válidos.
    El algoritmo se fija en el servidor: nunca se acepta el que declare el token.
    """
    payload = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM],
        options={"require": ["exp", "iat", "sub"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Tipo de token no válido")
    return payload
