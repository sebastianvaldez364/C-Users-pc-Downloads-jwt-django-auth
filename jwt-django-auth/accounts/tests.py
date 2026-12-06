import datetime
import json

import jwt
from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from .jwt_utils import create_access_token

User = get_user_model()

REGISTER = "/api/register/"
LOGIN = "/api/login/"
PROFILE = "/api/profile/"
PASSWORD = "ClaveSegura#2026"


def post_json(client, url, data):
    return client.post(url, data=json.dumps(data), content_type="application/json")


class AuthFlowTests(TestCase):
    def register(self, username="ana", password=PASSWORD):
        return post_json(self.client, REGISTER, {"username": username, "password": password})

    def token_for(self, username="ana"):
        self.register(username)
        response = post_json(self.client, LOGIN, {"username": username, "password": PASSWORD})
        return response.json()["access_token"]

    def get_profile(self, token=None, header=None):
        extra = {}
        if header is not None:
            extra["HTTP_AUTHORIZATION"] = header
        elif token is not None:
            extra["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        return self.client.get(PROFILE, **extra)

    # --- Registro -----------------------------------------------------------
    def test_registro_valido_no_expone_password(self):
        response = self.register()
        self.assertEqual(response.status_code, 201)
        body = response.content.decode()
        self.assertNotIn(PASSWORD, body)
        self.assertNotIn("password", body)
        user = User.objects.get(username="ana")
        self.assertNotEqual(user.password, PASSWORD)  # se guarda el hash
        self.assertTrue(user.check_password(PASSWORD))

    def test_registro_duplicado_se_rechaza(self):
        self.register()
        response = self.register()
        self.assertEqual(response.status_code, 409)
        self.assertEqual(User.objects.filter(username="ana").count(), 1)

    def test_registro_duplicado_ignora_mayusculas(self):
        self.register("ana")
        self.assertEqual(self.register("ANA").status_code, 409)
        self.assertEqual(User.objects.count(), 1)

    def test_registro_campos_obligatorios(self):
        self.assertEqual(post_json(self.client, REGISTER, {"username": "ana"}).status_code, 400)
        self.assertEqual(post_json(self.client, REGISTER, {"password": PASSWORD}).status_code, 400)
        self.assertEqual(post_json(self.client, REGISTER, {}).status_code, 400)
        self.assertEqual(User.objects.count(), 0)

    def test_registro_json_invalido(self):
        response = self.client.post(REGISTER, data="no es json", content_type="application/json")
        self.assertEqual(response.status_code, 400)

    def test_registro_password_debil(self):
        self.assertEqual(self.register(password="1234").status_code, 400)
        self.assertEqual(User.objects.count(), 0)

    # --- Inicio de sesión ---------------------------------------------------
    def test_login_valido_devuelve_jwt(self):
        self.register()
        response = post_json(self.client, LOGIN, {"username": "ana", "password": PASSWORD})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["token_type"], "Bearer")
        payload = jwt.decode(
            data["access_token"], settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
        )
        self.assertEqual(payload["username"], "ana")
        self.assertIn("exp", payload)

    def test_login_password_incorrecta(self):
        self.register()
        response = post_json(self.client, LOGIN, {"username": "ana", "password": "otra-clave-X9"})
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("access_token", response.json())

    def test_login_usuario_inexistente(self):
        response = post_json(self.client, LOGIN, {"username": "nadie", "password": PASSWORD})
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("access_token", response.json())

    # --- Ruta protegida / middleware ---------------------------------------
    def test_registro_y_login_no_requieren_token(self):
        self.assertEqual(self.register().status_code, 201)
        self.assertEqual(
            post_json(self.client, LOGIN, {"username": "ana", "password": PASSWORD}).status_code, 200
        )

    def test_token_valido_accede(self):
        response = self.get_profile(token=self.token_for())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["username"], "ana")

    def test_sin_token(self):
        response = self.get_profile()
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("username", response.json())

    def test_token_invalido(self):
        self.assertEqual(self.get_profile(token="esto.no.esjwt").status_code, 401)

    def test_esquema_incorrecto(self):
        token = self.token_for()
        self.assertEqual(self.get_profile(header=f"Basic {token}").status_code, 401)
        self.assertEqual(self.get_profile(header=token).status_code, 401)
        self.assertEqual(self.get_profile(header="Bearer").status_code, 401)

    def test_token_vencido(self):
        self.register()
        user = User.objects.get(username="ana")
        with override_settings(JWT_ACCESS_TTL_SECONDS=-10):
            token = create_access_token(user)
        response = self.get_profile(token=token)
        self.assertEqual(response.status_code, 401)
        self.assertIn("vencido", response.json()["error"])

    def test_token_firmado_con_otra_clave(self):
        self.register()
        user = User.objects.get(username="ana")
        now = datetime.datetime.now(datetime.timezone.utc)
        forged = jwt.encode(
            {"sub": str(user.pk), "type": "access", "iat": now,
             "exp": now + datetime.timedelta(minutes=5)},
            "x" * 40,
            algorithm="HS256",
        )
        self.assertEqual(self.get_profile(token=forged).status_code, 401)

    def test_token_sin_firma_alg_none(self):
        self.register()
        user = User.objects.get(username="ana")
        now = datetime.datetime.now(datetime.timezone.utc)
        unsigned = jwt.encode(
            {"sub": str(user.pk), "type": "access", "iat": now,
             "exp": now + datetime.timedelta(minutes=5)},
            None,
            algorithm="none",
        )
        self.assertEqual(self.get_profile(token=unsigned).status_code, 401)

    def test_token_de_usuario_eliminado(self):
        token = self.token_for()
        User.objects.all().delete()
        self.assertEqual(self.get_profile(token=token).status_code, 401)

    def test_token_de_usuario_inactivo(self):
        token = self.token_for()
        User.objects.filter(username="ana").update(is_active=False)
        self.assertEqual(self.get_profile(token=token).status_code, 401)

    def test_metodo_no_permitido_con_token_valido(self):
        token = self.token_for()
        response = self.client.post(PROFILE, HTTP_AUTHORIZATION=f"Bearer {token}")
        self.assertEqual(response.status_code, 405)
