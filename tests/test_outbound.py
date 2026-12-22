"""Peticiones salientes: certificado verificado, redirecciones y permiso por defecto."""
import ipaddress
import ssl

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestServer

from cyberhound.api.server import ROLE_PERMISSIONS, _required_permission
from cyberhound.core import scope
from cyberhound.core.agent import AgentConfig, AgentReporter
from cyberhound.core.multitenancy import current_tenant
from cyberhound.core.notifications import NotificationConfig, NotificationManager
from cyberhound.core.security import TLSManager
from cyberhound.core.siem import SIEMConfig, SIEMIntegration
from cyberhound.scanners.web_headers import WebHeadersScanner


@pytest_asyncio.fixture
async def tls_server(tmp_path, monkeypatch):
    monkeypatch.setattr(TLSManager, "get_cert_dir", classmethod(lambda cls: tmp_path))
    for var in ("CH_OUTBOUND_CA_FILE", "CH_OUTBOUND_TLS_INSECURE"):
        monkeypatch.delenv(var, raising=False)
    cert, key = TLSManager.generate_self_signed()
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(cert, key)
    seen = []

    async def handler(request):
        seen.append(request.headers.get("Authorization"))
        return web.json_response({"data": {"token": "t"}})
    app = web.Application()
    app.router.add_route("*", "/{p:.*}", handler)
    srv = TestServer(app, scheme="https")
    await srv.start_server(ssl=ctx)
    yield f"https://127.0.0.1:{srv.port}", cert, seen
    await srv.close()


async def _send_all(url):
    siem = SIEMIntegration(SIEMConfig(
        wazuh_enabled=True, wazuh_api_url=url, wazuh_api_user="u", wazuh_api_pass="p",
        elk_enabled=True, elk_url=url, elk_api_key="k", splunk_enabled=True, splunk_hec_url=url, splunk_hec_token="s"))
    agent = AgentReporter(AgentConfig(mode="agent", manager_url=url, agent_key="clave"))
    return [*(await siem.test()).values(), await agent.heartbeat(), await agent.report_scan([], "audit")]


async def test_no_se_envian_credenciales_a_un_certificado_desconocido(tls_server, monkeypatch):
    url, cert, seen = tls_server
    assert not any(await _send_all(url)) and seen == []
    monkeypatch.setenv("CH_OUTBOUND_CA_FILE", str(cert))
    assert all(await _send_all(url)) and seen
    monkeypatch.delenv("CH_OUTBOUND_CA_FILE")
    monkeypatch.setenv("CH_OUTBOUND_TLS_INSECURE", "true")
    assert all(await _send_all(url))


@pytest_asyncio.fixture
async def redirector():
    hits = []

    async def go(request):
        raise web.HTTPTemporaryRedirect(f"http://127.0.0.1:{request.url.port}/interno")

    async def internal(request):
        hits.append(request.method)
        return web.Response(headers={"X-Frame-Options": "DENY"})
    app = web.Application()
    app.router.add_route("*", "/go", go)
    app.router.add_route("*", "/interno", internal)
    srv = TestServer(app)
    await srv.start_server()
    yield f"http://localhost:{srv.port}/go", hits
    await srv.close()


async def test_el_webhook_no_sigue_redirecciones(redirector):
    url, hits = redirector
    manager = NotificationManager(NotificationConfig(webhook_enabled=True, webhook_url=url))
    with pytest.raises(RuntimeError, match="307"):
        await manager._send_webhook("hola", "info")
    assert hits == []


async def test_analisis_web_de_una_organizacion_no_salta_a_la_red_interna(redirector):
    url, hits = redirector
    token = current_tenant.set("acme")
    try:
        await WebHeadersScanner.full_scan(urls=[url])
    finally:
        current_tenant.reset(token)
    assert hits == []
    await WebHeadersScanner.full_scan(urls=[url])      # la plataforma sí las sigue
    assert hits == ["GET"]


async def test_es_publica(monkeypatch):
    async def fake(host):
        return [ipaddress.ip_address(a) for a in {"a.es": ["1.1.1.1"], "b.es": ["1.1.1.1", "10.0.0.1"]}.get(host, [])]
    monkeypatch.setattr(scope, "_resolve", fake)
    assert [await scope._is_public(h) for h in ("a.es", "b.es", "c.es", "169.254.169.254")] == [True, False, False, False]


def test_escritura_sin_clasificar_solo_para_el_administrador():
    assert _required_permission("POST", "/api/ruta-nueva") == "users"
    assert "users" not in ROLE_PERMISSIONS["operator"]
    for path in ("/api/me/password", "/api/tokens", "/api/tokens/3", "/api/sessions/x", "/api/auth/2fa/setup",
                 "/api/report/pdf", "/api/report/html", "/api/agent/report"):
        assert _required_permission("POST", path) == "view", path
