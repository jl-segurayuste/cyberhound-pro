"""
Autenticación para la API de CyberHound.

Niveles disponibles (configurables en config.yaml):
  - jwt:   JWT firmado con HS256. Recomendado para producción local.
  - basic: HTTP Basic Auth sobre HTTPS. Mínimo aceptable.
  - none:  Sin autenticación (solo para localhost en desarrollo).

NUNCA exponer sin autenticación en una red no aislada.
"""
from __future__ import annotations

import base64
import secrets
from datetime import UTC, datetime, timedelta
from html import escape as _html_escape

import jwt  # PyJWT
from aiohttp import web

from cyberhound.core import passwords
from cyberhound.core.logging import audit_log, get_logger
from cyberhound.core.multitenancy import DEFAULT_TENANT, current_tenant, tenant_from_host
from cyberhound.core.security import CsrfProtection, RateLimiter, _get_real_ip

logger = get_logger("auth")

# Cabecera estándar
AUTH_COOKIE = "ch_token"
AUTH_HEADER = "Authorization"
# Cookie del paso intermedio "contraseña OK, falta el código 2FA" -- separada
# de AUTH_COOKIE para que un token pendiente nunca pueda usarse como sesión.
PENDING_2FA_COOKIE = "ch_2fa_pending"
# Tenant que está mirando el superadmin (multi-tenant); solo cuenta para él
TENANT_COOKIE = "ch_tenant"
_PENDING_2FA_TTL = timedelta(minutes=5)

# Rutas que no requieren autenticación (exactas, salvo los estáticos). /metrics solo es
# público desde el propio host (Prometheus local): detrás de un proxy pide sesión.
PUBLIC_ROUTES = {"/health", "/login", "/favicon.ico"}
PUBLIC_PREFIXES = ("/static/",)
LOOPBACK_ROUTES = {"/metrics"}

# Endpoints de agentes remotos: no usan JWT sino "Authorization: AgentKey <clave>",
# que verifica el propio handler contra la clave configurada.
AGENT_ROUTES = {"/api/agent/report", "/api/agent/heartbeat"}

# Hash de relleno para que un usuario inexistente tarde lo mismo que uno real
_DUMMY_HASH = passwords.hash_password(secrets.token_hex(16))

# Rate limiter global para /login (5 intentos / 15 minutos)
_login_rate_limiter = RateLimiter(max_attempts=5, window_seconds=900, block_seconds=900)
# Códigos 2FA fallidos por cuenta (al entrar y al desactivarlo desde una sesión abierta)
_code_rate_limiter = RateLimiter(max_attempts=5, window_seconds=900, block_seconds=900)
_csrf = CsrfProtection()


async def code_attempts_allowed(tenant: str, username: str) -> tuple[bool, int]:
    return await _code_rate_limiter.is_allowed(f"2fa:{tenant}:{username}")


async def record_code_attempt(tenant: str, username: str, ok: bool) -> None:
    key = f"2fa:{tenant}:{username}"
    await (_code_rate_limiter.record_success(key) if ok else _code_rate_limiter.record_failure(key))


class AuthConfig:
    def __init__(
        self,
        mode: str = "jwt",
        secret: str | None = None,
        username: str = "admin",
        password_hash: str | None = None,
        token_ttl_hours: int = 8,
        localhost_only: bool = False,
    ) -> None:
        self.mode = mode
        # Secreto persistente — si no hay en config, se genera y se advierte
        if secret:
            self.secret = secret
        else:
            self.secret = secrets.token_hex(32)
            logger.warning(
                "JWT secret no configurado — se usará uno temporal que se invalida al reiniciar. "
                "Añade 'auth.secret' a config.yaml para sesiones persistentes."
            )
        self.username = username
        self.password_hash = password_hash or self._default_hash()
        self.token_ttl = timedelta(hours=token_ttl_hours)
        self.localhost_only = localhost_only

    @staticmethod
    def _default_hash() -> str:
        """Sin contraseña configurada nadie puede entrar como admin (antes valía 'cyberhound')."""
        return passwords.hash_password(secrets.token_urlsafe(32))

    def verify_password(self, password: str) -> bool:
        # KDF salado (PBKDF2); verifica también hashes SHA-256 antiguos.
        return passwords.verify_password(password, self.password_hash or "")

    def issue_jwt(self, username: str, tenant: str = DEFAULT_TENANT, jti: str | None = None) -> str:
        payload = {
            "sub": username,
            # Organización de la sesión (multi-tenant); la fija el login y nadie la puede cambiar
            "tenant": tenant,
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + self.token_ttl,
            # Id de la sesión (tabla sessions): cerrar sesión o cambiar la contraseña la revoca
            "jti": jti or secrets.token_hex(16),
        }
        return jwt.encode(payload, self.secret, algorithm="HS256")

    def verify_jwt(self, token: str) -> dict | None:
        """Payload de un token de SESIÓN válido. Los de propósito especial (pending_2fa)
        se firman con el mismo secreto pero nunca valen como sesión: antes sí, y con la
        cookie del paso intermedio se entraba sin el código 2FA."""
        try:
            payload = jwt.decode(token, self.secret, algorithms=["HS256"], options={"require": ["exp", "sub"]})
            if payload.get("purpose"):
                logger.warning("Token de propósito '%s' usado como sesión", payload.get("purpose"))
                return None
            return payload
        except jwt.ExpiredSignatureError:
            logger.warning("JWT expirado")
            return None
        except jwt.InvalidTokenError as e:
            logger.warning("JWT inválido: %s", e)
            return None

    def issue_pending_2fa_token(self, username: str, tenant: str = DEFAULT_TENANT) -> str:
        """Token de corta duración (5 min) para el paso intermedio entre
        contraseña correcta y código 2FA -- nunca sirve como sesión."""
        payload = {
            "sub": username,
            "tenant": tenant,
            "purpose": "pending_2fa",
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + _PENDING_2FA_TTL,
        }
        return jwt.encode(payload, self.secret, algorithm="HS256")

    def pending_2fa_claims(self, token: str) -> tuple[str, str] | None:
        """(usuario, tenant) del token de "pendiente de 2FA", o None."""
        try:
            payload = jwt.decode(token, self.secret, algorithms=["HS256"])
        except jwt.InvalidTokenError:
            return None
        if payload.get("purpose") != "pending_2fa" or not payload.get("sub"):
            return None
        return payload["sub"], payload.get("tenant", DEFAULT_TENANT)

    def verify_pending_2fa_token(self, token: str) -> str | None:
        """Devuelve el usuario si el token de "pendiente de 2FA" es válido, o
        None. Comprueba `purpose` explícitamente para que este token de vida
        corta nunca pueda confundirse con uno de sesión completa (que no
        lleva ese campo)."""
        try:
            payload = jwt.decode(token, self.secret, algorithms=["HS256"])
        except jwt.InvalidTokenError:
            return None
        if payload.get("purpose") != "pending_2fa":
            return None
        return payload.get("sub")


API_TOKEN_PREFIX = "cht_"
_ROLE_ORDER = {"viewer": 0, "operator": 1, "admin": 2}


def redirect(location: str) -> web.Response:
    """302 al que se le pueden poner/quitar cookies (devolver un HTTPFound está obsoleto en aiohttp)."""
    return web.Response(status=302, headers={"Location": location})


def make_api_token(tenant: str) -> tuple[str, str, str]:
    """(token completo, id, hash del secreto). Formato: cht_<tenant>.<id>.<secreto>."""
    token_id, secret = secrets.token_hex(6), secrets.token_urlsafe(32)
    return f"{API_TOKEN_PREFIX}{tenant}.{token_id}.{secret}", token_id, _hash_secret(secret)


def _hash_secret(secret: str) -> str:
    import hashlib
    return hashlib.sha256(secret.encode()).hexdigest()   # 256 bits aleatorios: no hace falta un KDF lento


def cap_role(role: str, token_role: str | None) -> str:
    """El rol efectivo con un token nunca supera al del usuario."""
    if not token_role:
        return role
    return min(role, token_role, key=lambda r: _ROLE_ORDER.get(r, -1))


async def _verify_api_token(request: web.Request, raw: str) -> str | None:
    try:
        tenant, token_id, secret = raw[len(API_TOKEN_PREFIX):].split(".", 2)
    except ValueError:
        return None
    server = request.app.get(SERVER_KEY)
    if server is None or not await _open_tenant(server, tenant):
        return None
    ctx = current_tenant.set(tenant)
    try:
        row = await server.db.get_api_token(token_id)
        if not row or not secrets.compare_digest(row["token_hash"], _hash_secret(secret)):
            return None
        if row.get("expires_at") and datetime.fromisoformat(row["expires_at"]) <= datetime.now(UTC):
            return None
        last = row.get("last_used")
        if not last or datetime.now(UTC) - datetime.fromisoformat(last) > timedelta(minutes=1):
            await server.db.touch_api_token(token_id)
    finally:
        current_tenant.reset(ctx)
    request[AUTH_USER], request[AUTH_TENANT] = row["username"], tenant
    request[AUTH_TOKEN_ID], request[AUTH_TOKEN_ROLE] = token_id, row["role"]
    return row["username"]


def _via_proxy(request: web.Request) -> bool:
    """Un proxy local (nginx, Caddy) llega desde 127.0.0.1 pero en nombre de otro cliente."""
    return bool(request.headers.get("X-Forwarded-For") or request.headers.get("X-Real-IP"))


def _is_localhost(request: web.Request) -> bool:
    peer = request.transport and request.transport.get_extra_info("peername")
    if peer:
        ip = peer[0]
        return ip in ("127.0.0.1", "::1", "localhost")
    return False


async def verify_credentials(cfg: AuthConfig, server, username: str, password: str,
                             tenant: str = DEFAULT_TENANT) -> bool:
    """Admin de config.yaml o usuario activo de la BD (los de Ajustes › Usuarios).

    Antes solo se aceptaba el usuario de config.yaml: los usuarios creados desde
    la UI se guardaban pero nunca podían iniciar sesión. En multi-tenant el admin
    de config.yaml solo existe en "default"; en el resto la BD es la del tenant
    (el llamante fija current_tenant).
    """
    if username == cfg.username and tenant == DEFAULT_TENANT:
        return cfg.verify_password(password)
    db_user = await server.db.get_user(username) if server and username else None
    if not db_user:
        passwords.verify_password(password, _DUMMY_HASH)
        return False
    return passwords.verify_password(password, db_user.get("password_hash") or "")


def _extract_token(request: web.Request) -> str | None:
    auth_header = request.headers.get(AUTH_HEADER, "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:]
    return request.cookies.get(AUTH_COOKIE)


def _extract_basic(request: web.Request) -> tuple[str, str] | None:
    auth_header = request.headers.get(AUTH_HEADER, "")
    if not auth_header.startswith("Basic "):
        return None
    try:
        decoded = base64.b64decode(auth_header[6:]).decode()
        user, _, pwd = decoded.partition(":")
        return user, pwd
    except Exception:
        return None


@web.middleware
async def auth_middleware(request: web.Request, handler):
    """Middleware de autenticación con rate limiting integrado."""
    cfg: AuthConfig = request.app[AUTH_CONFIG_KEY]

    # Rutas públicas siempre pasan
    if request.path in PUBLIC_ROUTES or request.path.startswith(PUBLIC_PREFIXES):
        return await handler(request)
    if request.path in LOOPBACK_ROUTES and _is_localhost(request) and not _via_proxy(request):
        return await handler(request)

    if request.path in AGENT_ROUTES and request.headers.get(AUTH_HEADER, "").startswith("AgentKey "):
        return await handler(request)

    # Modo none: solo localhost
    if cfg.mode == "none":
        if not _is_localhost(request):
            audit_log.auth_failure(_get_real_ip(request), "modo=none, no es localhost")
            raise web.HTTPForbidden(reason="Solo acceso desde localhost en modo sin autenticación")
        return await handler(request)

    # Modo basic con rate limiting
    if cfg.mode == "basic":
        ip = _get_real_ip(request)
        allowed, wait = await _login_rate_limiter.is_allowed(ip)
        if not allowed:
            raise web.HTTPTooManyRequests(
                reason=f"Demasiados intentos. Espera {wait}s.",
                headers={"Retry-After": str(wait)},
            )
        creds = _extract_basic(request)
        if not creds or not await verify_credentials(cfg, request.app.get(SERVER_KEY), *creds):
            await _login_rate_limiter.record_failure(ip)
            audit_log.auth_failure(ip, "Basic Auth fallido")
            raise web.HTTPUnauthorized(
                headers={"WWW-Authenticate": 'Basic realm="CyberHound"'}
            )
        await _login_rate_limiter.record_success(ip)
        audit_log.auth_success(ip, creds[0])
        request[AUTH_USER] = creds[0]
        return await handler(request)

    # Token de API ("Authorization: Bearer cht_…"), para scripts y CI
    bearer = request.headers.get(AUTH_HEADER, "")
    if bearer.startswith("Bearer " + API_TOKEN_PREFIX):
        user = await _verify_api_token(request, bearer[7:])
        if not user:
            audit_log.auth_failure(_get_real_ip(request), "Token de API inválido, revocado o caducado")
            raise web.HTTPUnauthorized(reason="Token de API inválido")
        return await handler(request)

    # Modo JWT
    token = _extract_token(request)
    if not token:
        if "text/html" in request.headers.get("Accept", "") or request.path == "/":
            raise web.HTTPFound("/login")
        raise web.HTTPUnauthorized(reason="Token JWT requerido")

    payload = cfg.verify_jwt(token)
    # Sin jti no hay sesión que comprobar ni revocar (JWT de antes de 6.5): se pide iniciar sesión otra vez
    if payload and not payload.get("jti"):
        payload = None
    if not payload:
        audit_log.auth_failure(_get_real_ip(request), "JWT inválido o expirado")
        # Si es una petición de navegador, redirigir al login con mensaje
        if "text/html" in request.headers.get("Accept", "") or request.path == "/":
            response = redirect("/login?error=Sesión+expirada.+Inicia+sesión+de+nuevo.")
            response.del_cookie(AUTH_COOKIE)  # limpiar cookie inválida
            return response
        raise web.HTTPUnauthorized(reason="Token JWT inválido o expirado")

    audit_log.auth_success(_get_real_ip(request), payload["sub"])
    request[AUTH_USER] = payload["sub"]
    request[AUTH_TENANT] = payload.get("tenant", DEFAULT_TENANT)
    request[AUTH_JTI] = payload.get("jti")   # rbac_middleware comprueba que la sesión siga viva
    return await handler(request)


def _is_https(request: web.Request) -> bool:
    """Detecta si la conexión es HTTPS."""
    # aiohttp expone si hay SSL context activo
    if request.secure:
        return True
    # Cabecera de proxy inverso
    proto = request.headers.get("X-Forwarded-Proto", "")
    return proto.lower() == "https"


def setup_auth_routes(app: web.Application, cfg: AuthConfig) -> None:
    """Registra las rutas de login/logout con rate limiting y CSRF."""
    app[AUTH_CONFIG_KEY] = cfg

    # Tarea periódica de limpieza del rate limiter
    async def _cleanup_task():
        while True:
            await asyncio.sleep(300)
            await _login_rate_limiter.cleanup_expired()
            await _code_rate_limiter.cleanup_expired()

    async def on_startup(app):
        app[RL_CLEANUP_KEY] = asyncio.ensure_future(_cleanup_task())

    async def on_cleanup(app):
        app[RL_CLEANUP_KEY].cancel()

    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)

    async def login_page(request: web.Request) -> web.Response:
        csrf_token = CsrfProtection.get_or_create_token(request)
        error = request.query.get("error", "")
        err_html = f'<p class="err">❌ {_h(error)}</p>' if error else ""
        pending_token = request.cookies.get(PENDING_2FA_COOKIE)
        # Contraseña ya verificada, falta el código -- muestra el paso 2 en
        # vez del formulario de usuario/contraseña.
        template = _CODE_HTML if pending_token and cfg.verify_pending_2fa_token(pending_token) else _LOGIN_HTML
        server = request.app.get(SERVER_KEY)
        tenant_field = ""
        if _mt_enabled(server):
            # Vacío = la plataforma (superadmin); el subdominio la rellena si coincide con un tenant
            guess = tenant_from_host(request.host)
            value = guess if guess and server.tenants.is_active(guess) else ""
            tenant_field = (f'<input type="text" name="tenant" placeholder="Organización (vacío = plataforma)" '
                            f'autocomplete="organization" value="{_h(value)}">')
        html = (template.replace("__ERROR__", err_html).replace("__CSRF__", csrf_token)
                .replace("__TENANT__", tenant_field))
        response = web.Response(text=html, content_type="text/html")
        # Inyectar cookie con Secure correcto según si hay TLS
        CsrfProtection.inject_token(response, csrf_token, is_https=_is_https(request))
        return response

    async def login_post(request: web.Request) -> web.Response:
        ip = _get_real_ip(request)

        # Rate limiting ANTES de cualquier procesamiento
        allowed, wait = await _login_rate_limiter.is_allowed(ip)
        if not allowed:
            logger.warning("Login bloqueado por rate limit: %s (espera %ds)", ip, wait)
            raise web.HTTPFound(f"/login?error=Demasiados+intentos.+Espera+{wait}+segundos.")

        # Leer el body UNA SOLA VEZ (aiohttp no permite leerlo dos veces)
        try:
            data = await request.post()
        except Exception:
            raise web.HTTPBadRequest() from None

        # ── Verificar CSRF aquí (no en middleware) ─────────────────────────
        # El middleware exenta /login para que podamos leer el body antes
        cookie_token = request.cookies.get(CsrfProtection.COOKIE_NAME)
        form_token   = data.get(CsrfProtection.FIELD_NAME, "")

        if not cookie_token:
            logger.warning("Login CSRF: cookie '%s' ausente desde %s",
                           CsrfProtection.COOKIE_NAME, ip)
            # Redirigir al login para que el navegador obtenga la cookie
            raise web.HTTPFound("/login?error=Sesión+expirada.+Intenta+de+nuevo.")

        if not isinstance(form_token, str) or not form_token or \
                not secrets.compare_digest(cookie_token.encode("utf-8", "replace"), form_token.encode("utf-8", "replace")):
            logger.warning("Login CSRF: token inválido desde %s", ip)
            audit_log.auth_failure(ip, "CSRF mismatch en /login")
            raise web.HTTPFound("/login?error=Error+de+seguridad.+Recarga+la+página.")

        https = _is_https(request)
        server = request.app.get(SERVER_KEY)

        # ── Segundo paso: la contraseña ya se verificó, falta el código 2FA.
        # Bug real encontrado 2026-08-09: este paso NO EXISTÍA -- totp_enabled
        # se guardaba y se mostraba en la UI, pero login_post nunca lo
        # consultaba, así que activar 2FA no protegía el login en absoluto.
        pending_token = request.cookies.get(PENDING_2FA_COOKIE)
        if pending_token:
            claims = cfg.pending_2fa_claims(pending_token)
            pending_user, pending_tenant = claims if claims else (None, DEFAULT_TENANT)
            if claims and server is not None and not await _open_tenant(server, pending_tenant):
                pending_user = None
            if not pending_user:
                response = redirect(
                    "/login?error=Sesión+de+verificación+expirada.+Inicia+sesión+de+nuevo."
                )
                response.del_cookie(PENDING_2FA_COOKIE)
                return response

            code = str(data.get("code", "")).strip()
            # Además del límite por IP, uno por cuenta: cambiando de IP no se ganan intentos
            allowed, wait = await code_attempts_allowed(pending_tenant, pending_user)
            if not allowed:
                raise web.HTTPFound(f"/login?error=Demasiados+intentos.+Espera+{wait}+segundos.")
            from cyberhound.core.totp import TOTPManager
            ctx = current_tenant.set(pending_tenant)
            try:
                ok, _reason = (
                    await TOTPManager(server.db, cfg.secret).verify(pending_user, code)
                    if server else (False, "sin servidor")
                )
            finally:
                current_tenant.reset(ctx)
            await record_code_attempt(pending_tenant, pending_user, ok)
            if not ok:
                blocked, block_time = await _login_rate_limiter.record_failure(ip)
                audit_log.auth_failure(ip, f"2FA incorrecto para '{pending_user}'")
                await _audit(server, pending_tenant, "login", pending_user, ip, "código 2FA incorrecto", ok=False)
                if blocked:
                    response = redirect(
                        f"/login?error=Cuenta+bloqueada+{block_time}s+por+múltiples+intentos."
                    )
                    response.del_cookie(PENDING_2FA_COOKIE)
                    return response
                raise web.HTTPFound("/login?error=Código+de+verificación+incorrecto.")

            await _login_rate_limiter.record_success(ip)
            token = await _start_session(server, cfg, request, pending_user, pending_tenant)
            audit_log.auth_success(ip, pending_user)
            response = redirect("/")
            response.set_cookie(
                AUTH_COOKIE, token,
                httponly=True, samesite="Strict", secure=https,
                max_age=int(cfg.token_ttl.total_seconds()),
            )
            response.del_cookie(PENDING_2FA_COOKIE)
            response.del_cookie(CsrfProtection.COOKIE_NAME)
            return response

        # ── Primer paso: verificar usuario + contraseña ─────────────────────
        username = str(data.get("username", "")).strip()[:64]
        password = str(data.get("password", ""))
        tenant = DEFAULT_TENANT
        if _mt_enabled(server):
            tenant = str(data.get("tenant", "")).strip().lower()[:32] or DEFAULT_TENANT

        tenant_ok = server is None or await _open_tenant(server, tenant)
        ctx = current_tenant.set(tenant if tenant_ok else DEFAULT_TENANT)
        try:
            valid = tenant_ok and await verify_credentials(cfg, server, username, password, tenant)
            if not tenant_ok:
                passwords.verify_password(password, _DUMMY_HASH)   # mismo tiempo que un fallo normal
            db_user = await server.db.get_user(username) if (valid and server) else None
            # Rehash transparente también para los usuarios de la BD (el admin de
            # config.yaml se migra más abajo). Best-effort: nunca rompe el login.
            if db_user and passwords.needs_rehash(db_user.get("password_hash") or ""):
                try:
                    await server.db.update_user(username, password_hash=passwords.hash_password(password))
                    logger.info("Hash de contraseña migrado a PBKDF2 para '%s'", username)
                except Exception as e:  # noqa: BLE001 — nunca romper el login por esto
                    logger.warning("No se pudo migrar el hash de contraseña: %s", e)
        finally:
            current_tenant.reset(ctx)

        if not valid:
            blocked, block_time = await _login_rate_limiter.record_failure(ip)
            audit_log.auth_failure(ip, f"Login fallido para '{username}'")
            await _audit(server, tenant if tenant_ok else DEFAULT_TENANT, "login", username, ip,
                         "credenciales incorrectas" if tenant_ok else f"organización desconocida: {tenant}", ok=False)
            if blocked:
                raise web.HTTPFound(
                    f"/login?error=Cuenta+bloqueada+{block_time}s+por+múltiples+intentos."
                )
            raise web.HTTPFound("/login?error=Credenciales+incorrectas")

        # ── Contraseña correcta ──────────────────────────────────────────────
        # Con 2FA el contador NO se pone a cero hasta acertar el código: si no, repitiendo la contraseña
        # cada pocos intentos se podían probar códigos sin límite.
        if not (db_user and db_user.get("totp_enabled")):
            await _login_rate_limiter.record_success(ip)

        # Rehash transparente: si el hash almacenado es del formato antiguo
        # (SHA-256 sin sal), se migra a PBKDF2 ahora que tenemos la contraseña en
        # claro. Best-effort: un fallo de persistencia NUNCA debe romper el login.
        if tenant == DEFAULT_TENANT and username == cfg.username and passwords.needs_rehash(cfg.password_hash or ""):
            try:
                new_hash = passwords.hash_password(password)
                cfg.password_hash = new_hash
                full_cfg = getattr(server, "cfg", None)
                if full_cfg is not None and hasattr(full_cfg, "save"):
                    full_cfg.auth.password_hash = new_hash
                    full_cfg.save()
                logger.info("Hash de contraseña migrado a PBKDF2 para '%s'", username)
            except Exception as e:  # noqa: BLE001 — nunca romper el login por esto
                logger.warning("No se pudo migrar el hash de contraseña: %s", e)

        # ── ¿El usuario tiene 2FA activo? Si sí, aún no se le deja entrar ────
        if db_user and db_user.get("totp_enabled"):
            pending_token = cfg.issue_pending_2fa_token(username, tenant)
            response = redirect("/login")
            response.set_cookie(
                PENDING_2FA_COOKIE, pending_token,
                httponly=True, samesite="Strict", secure=https,
                max_age=int(_PENDING_2FA_TTL.total_seconds()),
            )
            response.del_cookie(CsrfProtection.COOKIE_NAME)
            return response

        # ── Login exitoso (sin 2FA) ──────────────────────────────────────────
        token = await _start_session(server, cfg, request, username, tenant)
        audit_log.auth_success(ip, username)

        response = redirect("/")
        response.set_cookie(
            AUTH_COOKIE, token,
            httponly=True,
            samesite="Strict",
            secure=https,      # True en HTTPS, False en HTTP (dev)
            max_age=int(cfg.token_ttl.total_seconds()),
        )
        # Invalidar la cookie CSRF usada (un token = un login)
        response.del_cookie(CsrfProtection.COOKIE_NAME)
        return response

    async def logout(request: web.Request) -> web.Response:
        # La sesión se revoca en el servidor: la cookie sola ya no vale aunque alguien la copiara
        payload = cfg.verify_jwt(request.cookies.get(AUTH_COOKIE, "")) if request.cookies.get(AUTH_COOKIE) else None
        server = request.app.get(SERVER_KEY)
        if payload and payload.get("jti") and server is not None:
            tenant = payload.get("tenant", DEFAULT_TENANT)
            if await _open_tenant(server, tenant):
                ctx = current_tenant.set(tenant)
                try:
                    await server.db.revoke_session(payload["jti"])
                finally:
                    current_tenant.reset(ctx)
                await _audit(server, tenant, "logout", payload.get("sub", ""), _get_real_ip(request))
        response = redirect("/login")
        response.del_cookie(AUTH_COOKIE)
        response.del_cookie(PENDING_2FA_COOKIE)
        response.del_cookie(CsrfProtection.COOKIE_NAME)
        response.del_cookie(TENANT_COOKIE)
        return response

    async def health(request: web.Request) -> web.Response:
        from cyberhound import __version__
        return web.json_response({"status": "ok", "version": __version__})

    app.router.add_get("/login",  login_page)
    app.router.add_post("/login", login_post)
    app.router.add_get("/logout", logout)
    app.router.add_get("/health", health)

    async def favicon(request: web.Request) -> web.Response:
        raise web.HTTPMovedPermanently("/static/favicon.svg")
    app.router.add_get("/favicon.ico", favicon)


def _mt_enabled(server) -> bool:
    cfg = getattr(server, "cfg", None)
    return bool(cfg is not None and cfg.multi_tenant.enabled)


async def _start_session(server, cfg: AuthConfig, request: web.Request, username: str, tenant: str) -> str:
    """Emite el JWT y registra su sesión (revocable) en la BD del tenant."""
    jti = secrets.token_hex(16)
    token = cfg.issue_jwt(username, tenant, jti=jti)
    db = getattr(server, "db", None)
    if db is not None and hasattr(db, "create_session"):
        ctx = current_tenant.set(tenant)
        try:
            await db.create_session(jti, username, (datetime.now(UTC) + cfg.token_ttl).isoformat(),
                                    _get_real_ip(request), request.headers.get("User-Agent", ""))
        finally:
            current_tenant.reset(ctx)
    await _audit(server, tenant, "login", username, _get_real_ip(request))
    return token


async def _audit(server, tenant: str, action: str, username: str, ip: str, detail: str = "", ok: bool = True):
    db = getattr(server, "db", None)
    if db is None or not hasattr(db, "add_audit_event"):
        return
    ctx = current_tenant.set(tenant)
    try:
        await db.add_audit_event(action, username, ip, detail=detail, ok=ok)
    except Exception as e:  # noqa: BLE001 — la auditoría nunca rompe un login
        logger.warning("No se pudo registrar el evento de auditoría: %s", e)
    finally:
        current_tenant.reset(ctx)


async def _open_tenant(server, tenant: str) -> bool:
    """True si el tenant existe y está activo (y deja su BD abierta para usarla)."""
    if tenant == DEFAULT_TENANT:
        return True
    tenants = getattr(server, "tenants", None)
    if tenants is None or not tenants.is_active(tenant):
        return False
    await server.tenant_dbs.ensure(tenant)
    return True


def _h(s: str) -> str:
    """Escapa HTML (comillas incluidas) para evitar XSS en mensajes y atributos."""
    return _html_escape(str(s), quote=True)


import asyncio  # noqa: E402 — import al final para evitar circular

from cyberhound.core.web_keys import (
    AUTH_CONFIG_KEY,
    AUTH_JTI,
    AUTH_TENANT,
    AUTH_TOKEN_ID,
    AUTH_TOKEN_ROLE,
    AUTH_USER,
    RL_CLEANUP_KEY,
    SERVER_KEY,
)

_LOGIN_HTML = """<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8"><link rel="icon" href="/static/favicon.svg" type="image/svg+xml"><title>CyberHound — Login</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
  body{background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;
       display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .box{background:#161b22;border:1px solid #30363d;border-radius:12px;
       padding:40px;width:320px;box-shadow:0 8px 32px rgba(0,0,0,.4)}
  h2{text-align:center;color:#58a6ff;margin-bottom:24px;font-size:1.1rem}
  .logo{text-align:center;font-size:2.2rem;margin-bottom:8px}
  input[type=text],input[type=password]{
    width:100%;background:#21262d;border:1px solid #30363d;color:#e6edf3;
    padding:10px 12px;border-radius:6px;font-size:.9rem;
    box-sizing:border-box;margin-bottom:12px;outline:none}
  input:focus{border-color:#58a6ff}
  button{width:100%;background:#58a6ff;color:#0d1117;border:none;padding:11px;
         border-radius:6px;font-weight:700;font-size:.95rem;cursor:pointer;
         margin-top:4px;transition:opacity .15s}
  button:hover{opacity:.85}
  .err{color:#f85149;font-size:.82rem;margin-top:10px;text-align:center;
       background:rgba(248,81,73,.1);padding:8px;border-radius:6px}
  .hint{color:#8b949e;font-size:.72rem;text-align:center;margin-top:14px}
</style></head>
<body><div class="box">
  <div class="logo">🐾</div>
  <h2>CyberHound Pro</h2>
  <form method="POST" action="/login">
    <input type="hidden" name="_csrf" value="__CSRF__">
    __TENANT__
    <input type="text" name="username" placeholder="Usuario"
           autocomplete="username" required autofocus>
    <input type="password" name="password" placeholder="Contraseña"
           autocomplete="current-password" required>
    <button type="submit">Entrar</button>
  </form>
  __ERROR__
  <p class="hint">Conexión cifrada con TLS</p>
</div></body></html>"""

_CODE_HTML = """<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8"><link rel="icon" href="/static/favicon.svg" type="image/svg+xml"><title>CyberHound — Verificación en dos pasos</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
  body{background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;
       display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .box{background:#161b22;border:1px solid #30363d;border-radius:12px;
       padding:40px;width:320px;box-shadow:0 8px 32px rgba(0,0,0,.4)}
  h2{text-align:center;color:#58a6ff;margin-bottom:24px;font-size:1.1rem}
  .logo{text-align:center;font-size:2.2rem;margin-bottom:8px}
  input[type=text]{
    width:100%;background:#21262d;border:1px solid #30363d;color:#e6edf3;
    padding:10px 12px;border-radius:6px;font-size:.9rem;letter-spacing:.2em;
    text-align:center;box-sizing:border-box;margin-bottom:12px;outline:none}
  input:focus{border-color:#58a6ff}
  button{width:100%;background:#58a6ff;color:#0d1117;border:none;padding:11px;
         border-radius:6px;font-weight:700;font-size:.95rem;cursor:pointer;
         margin-top:4px;transition:opacity .15s}
  button:hover{opacity:.85}
  .err{color:#f85149;font-size:.82rem;margin-top:10px;text-align:center;
       background:rgba(248,81,73,.1);padding:8px;border-radius:6px}
  .hint{color:#8b949e;font-size:.72rem;text-align:center;margin-top:14px}
</style></head>
<body><div class="box">
  <div class="logo">🐾</div>
  <h2>Verificación en dos pasos</h2>
  <form method="POST" action="/login">
    <input type="hidden" name="_csrf" value="__CSRF__">
    <input type="text" name="code" placeholder="Código de 6 dígitos"
           inputmode="numeric" autocomplete="one-time-code" required autofocus>
    <button type="submit">Verificar</button>
  </form>
  __ERROR__
  <p class="hint">Introduce el código de tu app de autenticación</p>
</div></body></html>"""
