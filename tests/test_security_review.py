"""Regresiones de la revisión de seguridad de diciembre de 2026."""
import asyncio
import time

import pytest
import pytest_asyncio
from aiohttp import FormData
from aiohttp.test_utils import TestClient, TestServer

from cyberhound.api.server import CyberHoundServer
from cyberhound.core import auth, passwords, quarantine, totp
from cyberhound.core.config import CyberHoundConfig
from cyberhound.core.database import UserRecord
from cyberhound.core.models import Finding
from cyberhound.core.security import RateLimiter
from cyberhound.core.totp import TOTPManager
from cyberhound.scanners.docker_image_scan import valid_image_name

PW = "clave-larga-1"
XFF = {"X-Forwarded-For": "203.0.113.7"}      # un cliente remoto: 127.0.0.1 no tiene límite de intentos


@pytest_asyncio.fixture
async def server(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "_login_rate_limiter", RateLimiter(5, 900, 900))
    monkeypatch.setattr(auth, "_code_rate_limiter", RateLimiter(5, 900, 900))
    monkeypatch.setattr(passwords, "ITERATIONS", 1000)
    monkeypatch.setattr(quarantine, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(quarantine, "QUARANTINE_DIR", tmp_path / "data" / "quarantine")
    monkeypatch.setattr(quarantine, "QUARANTINE_META", tmp_path / "data" / "quarantine" / "index.json")
    cfg = CyberHoundConfig()
    cfg.config_path = tmp_path / "config.yaml"
    cfg.db_path = str(tmp_path / "ch.db")
    cfg.auth.secret, cfg.auth.username = "s" * 48, "admin"
    cfg.auth.password_hash = passwords.hash_password(PW, iterations=1000)
    srv = CyberHoundServer(cfg)
    await srv.db.init()
    await srv.db.ensure_admin_exists("admin", cfg.auth.password_hash)
    for name, role in (("ope", "operator"), ("vis", "viewer")):
        await srv.db.create_user(UserRecord(username=name, role=role,
                                            password_hash=passwords.hash_password(PW, iterations=1000)))
    http = TestServer(srv.build_app())
    await http.start_server()
    srv.http, srv.clients = http, []
    yield srv
    for c in srv.clients:
        await c.close()
    await http.close()


async def _post_login(c, headers=XFF, **data):
    await c.get("/login", headers=headers)
    csrf = c.session.cookie_jar.filter_cookies(c.make_url("/"))["ch_csrf"].value
    r = await c.post("/login", data={"_csrf": csrf, **data}, headers=headers, allow_redirects=False)
    return r.headers.get("Location", "")


async def _client(server, user=None, headers=XFF):
    c = TestClient(server.http)
    server.clients.append(c)
    if user:
        await _post_login(c, headers, username=user, password=PW)
    return c


async def _enable_2fa(server, user):
    secret = totp.generate_secret()
    codes = totp.generate_recovery_codes()
    await server.db.set_totp_pending(user, secret, codes)
    assert await TOTPManager(server.db).activate_2fa(user, totp.generate_totp(secret, time.time() - 30))
    return secret, codes


@pytest.mark.asyncio
async def test_repetir_la_contrasena_no_da_mas_intentos_de_2fa(server):
    await _enable_2fa(server, "ope")
    tried = 0
    for _ in range(4):
        c = await _client(server, "ope")
        for i in range(4):
            loc = await _post_login(c, code=f"{i:06d}")
            if "bloqueada" in loc or "Espera" in loc:
                assert tried <= 5
                return
            tried += 1
    pytest.fail(f"{tried} códigos probados sin bloqueo")


@pytest.mark.asyncio
async def test_el_limite_de_2fa_es_tambien_por_cuenta(server):
    await _enable_2fa(server, "ope")
    for n in range(6):      # una IP distinta en cada intento
        ip = {"X-Forwarded-For": f"203.0.113.{20 + n}"}
        c = await _client(server, "ope", ip)
        loc = await _post_login(c, ip, code="000000")
    assert "Demasiados" in loc


@pytest.mark.asyncio
async def test_login_con_2fa_correcto_sigue_entrando(server):
    secret, _ = await _enable_2fa(server, "ope")
    c = await _client(server, "ope")
    assert await _post_login(c, code=totp.generate_totp(secret)) == "/"


@pytest.mark.asyncio
async def test_desactivar_2fa_tiene_limite(server):
    c = await _client(server, "ope")
    await _enable_2fa(server, "ope")
    st = [(await c.post("/api/auth/2fa/disable", json={"code": f"{i:06d}"})).status for i in range(8)]
    assert st[0] == 400 and st[-1] == 429
    assert (await server.db.get_user("ope"))["totp_enabled"]


@pytest.mark.asyncio
async def test_con_2fa_activo_no_se_regeneran_codigos_de_recuperacion(server):
    c = await _client(server, "ope")
    _, codes = await _enable_2fa(server, "ope")
    assert (await c.post("/api/auth/2fa/setup")).status == 409
    assert (await TOTPManager(server.db).verify("ope", codes[0]))[0]     # los de siempre siguen valiendo


@pytest.mark.asyncio
async def test_un_codigo_vale_una_vez_aunque_llegue_a_la_vez(server):
    secret, codes = await _enable_2fa(server, "ope")
    for code in (totp.generate_totp(secret), codes[0]):
        res = await asyncio.gather(*[TOTPManager(server.db).verify("ope", code) for _ in range(8)])
        assert [ok for ok, _ in res].count(True) == 1


@pytest.mark.asyncio
async def test_texto_no_ascii_en_login_no_da_500(server):
    c = await _client(server)
    await c.get("/login", headers=XFF)
    r = await c.post("/login", data={"_csrf": "ñ", "username": "a", "password": "b"}, allow_redirects=False)
    assert r.status == 302
    assert totp.find_matching_step(totp.generate_secret(), "１２３４５６") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("body", ["[]", '"x"', "null", "5", "{", "[" * 5000,
                                  '{"scan_id":"abc","findings":"x","frameworks":5,"name":[1],"slug":[],"password":123}'])
async def test_cuerpos_mal_formados_no_dan_500(server, body):
    c = await _client(server, "admin")
    for path in ("/api/users", "/api/tokens", "/api/suppressions", "/api/compliance", "/api/report/pdf", "/api/report/html",
                 "/api/tenants", "/api/schedules", "/api/config/keys", "/api/config/siem", "/api/quarantine",
                 "/api/import/audit", "/api/findings/explain", "/api/config/ssh-credentials"):
        r = await c.post(path, data=body, headers={"Content-Type": "application/json"})
        assert r.status < 500, (path, await r.text())


@pytest.mark.asyncio
async def test_importar_csv_y_json(server):
    c = await _client(server, "admin")
    for name, content in (("a.csv", b"Plugin ID,Risk,Host,Name\n1,High,10.0.0.1,Fallo\n"),
                          ("a.json", b'[{"id":"x","title":"Fallo","severity":"high","category":"c"}]')):
        form = FormData()
        form.add_field("file", content, filename=name)
        r = await c.post("/api/import/audit", data=form)
        assert r.status == 200 and (await r.json())["imported"] == 1, (name, await r.text())


def _q(filepath):
    return quarantine.quarantine_file(str(filepath), "f", "t")


@pytest.mark.asyncio
async def test_cuarentena_no_toca_datos_propios_enlaces_ni_ficheros_esenciales(server, tmp_path):
    own = tmp_path / "data" / "config.yaml"
    own.parent.mkdir(exist_ok=True)
    own.write_text("secreto")
    target = tmp_path / "real"
    target.write_text("x")
    (tmp_path / "enlace").symlink_to(target)
    for p in (own, tmp_path / "enlace", "/etc/passwd", "/proc/self/status"):
        assert not _q(p)[0]
    assert own.exists() and target.exists()


@pytest.mark.asyncio
async def test_restaurar_conserva_permisos_y_no_pisa(server, tmp_path):
    f = tmp_path / "clave.key"
    f.write_text("privado")
    f.chmod(0o640)
    assert _q(f)[0]
    name = quarantine.list_quarantine()[0]["quarantine_name"]
    f.write_text("otro")
    assert not quarantine.restore_file(name)[0] and f.read_text() == "otro"
    f.unlink()
    assert quarantine.restore_file(name)[0]
    assert f.read_text() == "privado" and f.stat().st_mode & 0o777 == 0o640


@pytest.mark.asyncio
async def test_solo_admin_restaura_en_otra_ruta(server, tmp_path):
    f = tmp_path / "m.sh"
    f.write_text("x")
    _q(f)
    name = quarantine.list_quarantine()[0]["quarantine_name"]
    url, dst = f"/api/quarantine/{name}/restore", tmp_path / "otra"
    r = await (await _client(server, "ope")).post(url, json={"path": str(dst)})
    assert r.status == 403 and not dst.exists()
    r = await (await _client(server, "admin")).post(url, json={"path": str(dst)})
    assert (await r.json())["ok"] and dst.exists()


def test_nombre_de_imagen_no_puede_ser_una_opcion():
    assert valid_image_name("ghcr.io/a/b:1.0") and valid_image_name("nginx@sha256:" + "a" * 64)
    for bad in ("--output=/etc/x", "-v", "", "a b", "a;id", None, 5):
        assert not valid_image_name(bad)


@pytest.mark.asyncio
@pytest.mark.parametrize("networks", ["--script=/tmp/x.nse", "-oN,/tmp/x", "10.0.0.0/24,-iL", "10.0.0.0/8", "a b"])
async def test_discover_no_pasa_opciones_a_nmap(server, monkeypatch, networks):
    from cyberhound.scanners import network

    commands = []

    async def fake(cmd, **_kw):
        commands.append(cmd)
        return type("P", (), {"stdout": "", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(network, "run_command", fake)
    monkeypatch.setattr(network, "command_exists", lambda name: name == "nmap")
    c = await _client(server, "admin")
    r = await c.get("/api/network/discover", params={"networks": networks})
    assert r.status == 400
    assert not [cmd for cmd in commands if cmd[0] == "nmap"]
    # Y aunque otro camino se olvide de validar, el escáner tampoco lo lanza
    await network.NetworkScanner().discover_hosts(networks=[networks])
    if networks != "10.0.0.0/8":
        assert not [cmd for cmd in commands if cmd[0] == "nmap"]
    r = await c.get("/api/network/discover", params={"networks": "192.0.2.0/24"})
    assert r.status == 200
    assert commands and ["nmap", "-sn", "-T4", "--open", "-oG", "-", "192.0.2.0/24"] in commands


@pytest.mark.asyncio
async def test_ldapsearch_no_lleva_la_clave_en_los_argumentos(monkeypatch):
    from pathlib import Path

    from cyberhound.scanners import ldap_audit

    seen = {}

    async def fake(cmd, **_kw):
        seen["cmd"], seen["pw"] = cmd, Path(cmd[cmd.index("-y") + 1]).read_text()
        return type("P", (), {"stdout": "", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(ldap_audit, "run_command", fake)
    monkeypatch.setattr(ldap_audit, "command_exists", lambda _n: True)
    await ldap_audit._ldapsearch("ldap://x", "dc=x", "cn=a", "clave-ñ", "(uid=*)", ["uid"])
    assert "clave-ñ" not in seen["cmd"] and seen["pw"] == "clave-ñ"


@pytest.mark.asyncio
async def test_operador_solo_aisla_lo_que_detecto_un_analisis(server, tmp_path):
    f = tmp_path / "raro.sh"
    f.write_text("x")
    finding = Finding(id="m1", category="malware/yara", severity="high", title="t", description="", remediation="",
                      file_path=str(f))
    ope, body = await _client(server, "ope"), {"filepath": str(f), "finding_id": "m1", "title": "t"}
    for origin in ("import", "agent"):           # lo que se importa o envía un agente no cuenta
        await server.db.complete_scan(await server.db.create_scan("malware", triggered_by=origin), [finding])
        r = await ope.post("/api/quarantine", json=body)
        assert r.status == 403 and f.exists(), origin
    await server.db.complete_scan(await server.db.create_scan("malware", triggered_by="manual"), [finding])
    r = await ope.post("/api/quarantine", json=body)
    assert (await r.json())["ok"] and not f.exists()
    other = tmp_path / "otro"
    other.write_text("x")
    r = await (await _client(server, "admin")).post("/api/quarantine", json={"filepath": str(other)})
    assert (await r.json())["ok"] and not other.exists()
