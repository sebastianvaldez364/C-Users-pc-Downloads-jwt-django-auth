# Autenticación con JWT en Django

Sistema de registro, inicio de sesión y ruta protegida con **JWT** (PyJWT) y un
**middleware** propio que valida el token. Se prueba con Postman.

## Estructura

```
config/            settings, urls, wsgi
accounts/
  jwt_utils.py     emisión y validación del JWT
  middleware.py    JWTAuthenticationMiddleware (valida Authorization: Bearer)
  views.py         register, login, profile
  urls.py          rutas de la API
  tests.py         pruebas automáticas
capturas/          capturas de Postman por caso
.env.example       plantilla de variables de entorno
requirements.txt   dependencias
```

Se usa el modelo `User` de Django (`django.contrib.auth`), por lo que las
migraciones necesarias son las propias de Django (no hay modelos nuevos).

## Instalación y ejecución

Requiere Python 3.10 o superior.

```bash
# 1. Entorno virtual
python -m venv venv
source venv/Scripts/activate      # Git Bash en Windows
# .\venv\Scripts\Activate.ps1     # PowerShell
# source venv/bin/activate        # Linux / macOS

# 2. Dependencias
pip install -r requirements.txt

# 3. Variables de entorno
cp .env.example .env
# Genera una clave y pégala en JWT_SECRET_KEY dentro de .env:
python -c "import secrets; print(secrets.token_urlsafe(48))"

# 4. Migraciones
python manage.py migrate

# 5. Servidor
python manage.py runserver
```

El servidor queda en `http://127.0.0.1:8000`.

### Variables de configuración

| Variable | Obligatoria | Descripción |
|---|---|---|
| `JWT_SECRET_KEY` | Sí | Clave privada de firma del JWT (mínimo 32 caracteres). Solo en `.env` o en el entorno; `.env` está en `.gitignore`. |
| `JWT_ACCESS_TTL_SECONDS` | No | Vigencia del token en segundos. Por defecto **60**. |
| `DJANGO_SECRET_KEY` | No | Clave de Django (hay un valor de desarrollo por defecto). |
| `DJANGO_DEBUG` | No | `1` (por defecto) o `0`. |

Si falta `JWT_SECRET_KEY`, el proyecto no arranca y muestra un mensaje de error.

### Vigencia del token

**60 segundos** (valor por defecto de `JWT_ACCESS_TTL_SECONDS`). Es corta a
propósito para poder probar el acceso y esperar a que venza. Se puede cambiar
en `.env` (por ejemplo `300` para 5 minutos).

## Rutas

Todas las URL terminan en `/` (sin la barra final, Django redirige y se puede
perder el encabezado `Authorization`). Cuerpo y respuestas en JSON.

### POST `/api/register/` — pública

Cuerpo:

```json
{ "username": "ana", "password": "ClaveSegura#2026" }
```

| Caso | Código | Respuesta |
|---|---|---|
| Registro correcto | 201 | `{"message": "...", "user": {"id": 1, "username": "ana"}}` (sin contraseña ni hash) |
| Campos ausentes o JSON inválido | 400 | `{"error": "..."}` |
| Contraseña débil / username inválido | 400 | `{"error": "...", "details": [...]}` |
| Username ya existente (sin distinguir mayúsculas) | 409 | `{"error": "El username ya está registrado."}` |

La contraseña se guarda con el hasheo de Django (`create_user`) y se valida con
los validadores de `AUTH_PASSWORD_VALIDATORS` (mínimo 8 caracteres, no común, no solo números).

### POST `/api/login/` — pública

Cuerpo: igual que el registro.

| Caso | Código | Respuesta |
|---|---|---|
| Credenciales correctas | 200 | `{"access_token": "<jwt>", "token_type": "Bearer", "expires_in": 60}` |
| Credenciales incorrectas | 401 | `{"error": "Credenciales incorrectas."}` (sin token) |
| Campos ausentes | 400 | `{"error": "..."}` |

El JWT (HS256) incluye `sub` (id), `username`, `type`, `iat` y `exp`.

### GET `/api/profile/` — protegida

Encabezado: `Authorization: Bearer <access_token>`.

| Caso | Código | Respuesta |
|---|---|---|
| Token válido y vigente | 200 | `{"id": 1, "username": "ana", "date_joined": "..."}` |
| Sin encabezado, formato incorrecto, token inválido, firma falsa, vencido o usuario inexistente/inactivo | 401 | `{"error": "..."}` + `WWW-Authenticate: Bearer` |

## Cómo funciona el middleware

`accounts.middleware.JWTAuthenticationMiddleware` está en `MIDDLEWARE` después
de `AuthenticationMiddleware`. Solo actúa sobre las rutas de
`JWT_PROTECTED_PREFIXES` (`/api/profile/`), por lo que registro y login se usan
antes de tener un token. En una ruta protegida:

1. Lee `Authorization` y exige el formato `Bearer <token>`.
2. Verifica firma y expiración con PyJWT, fijando el algoritmo en el servidor
   (se rechazan tokens `alg: none` o firmados con otra clave) y exigiendo `exp`, `iat` y `sub`.
3. Comprueba que `sub` corresponda a un usuario existente y activo.
4. Si todo es correcto asigna `request.user` y deja pasar la solicitud; si no,
   responde 401 sin ejecutar la vista.

Registro y login usan `@csrf_exempt` porque la API se consume con tokens y no con cookies de sesión.

## Pruebas automáticas

```bash
python manage.py test
```

## Pruebas en Postman (orden para reproducir)

Base: `http://127.0.0.1:8000`. En las peticiones POST usa *Body → raw → JSON*.

1. **Registro válido** — `POST /api/register/` con `{"username":"ana","password":"ClaveSegura#2026"}` → 201, sin contraseña en la respuesta.
2. **Registro duplicado** — repite la misma petición → 409.
3. **Inicio de sesión válido** — `POST /api/login/` con las mismas credenciales → 200 con `access_token`. Cópialo.
4. **Credenciales incorrectas** — `POST /api/login/` con otra contraseña → 401, sin token.
5. **Acceso con token válido** — `GET /api/profile/`, pestaña *Authorization → Bearer Token*, pega el token → 200. Hazlo antes de que pasen 60 s.
6. **Acceso sin token** — misma petición con *Authorization → No Auth* → 401.
7. **Token inválido** — *Bearer Token* con un valor como `abc.def.ghi` → 401.
8. **Token vencido** — vuelve a enviar el token del paso 3 pasados más de 60 s → 401 (“El token ha vencido.”). Haz login otra vez y con el token nuevo recuperas el acceso (200).

Guarda las capturas en `capturas/` con nombres como `01-registro-valido.png`,
mostrando método, URL, código de estado y la parte de la respuesta que
comprueba el resultado. Oculta contraseñas, tokens completos y la clave de firma.
