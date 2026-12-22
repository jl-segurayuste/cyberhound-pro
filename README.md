# CyberHound Pro

**Español** · [English](README.en.md)

**Plataforma de auditoría, seguridad y monitoreo continuo para PYMEs**

> Analiza tu red, servidores, contenedores, webs y código. Detecta vulnerabilidades, malware y configuraciones inseguras, corrige con un clic (y deshace) y vigila en tiempo real. Una instancia o varias organizaciones aisladas (multi-tenant).

[![Versión](https://img.shields.io/badge/versión-v6.8.7-blue.svg)](cyberhound/__init__.py)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://python.org)
[![CI](https://github.com/jl-segurayuste/cyberhound-pro/actions/workflows/docker.yml/badge.svg?branch=master)](https://github.com/jl-segurayuste/cyberhound-pro/actions/workflows/docker.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

---

## Índice

- [¿Qué hace?](#qué-hace)
- [Capturas](#capturas)
- [Requisitos](#requisitos)
- [Instalación](#instalación)
- [Corrección automática y deshacer](#corrección-automática-y-deshacer)
- [Documentación](#documentación)
- [Ideas para futuras versiones](#ideas-para-futuras-versiones)
- [Licencia](#licencia)

---

## ¿Qué hace?

CyberHound Pro es una herramienta todo-en-uno de ciberseguridad para entornos Linux sin equipo de seguridad dedicado:

| Módulo | Descripción |
|--------|-------------|
| **Hardening** | 31 checks del sistema con corrección automática (y deshacer) de la mayoría |
| **Red** | Descubrimiento (nmap/arp-scan), sistema operativo, CVEs y auditoría SSH de cada host |
| **SSH remoto** | Auditoría de varios hosts en paralelo y corrección remota segura |
| **Malware** | YARA, hashes (VirusTotal/MalwareBazaar), auditd, cron y webshells; cuarentena |
| **Docker + K8s** | 7 checks de Docker + 11 de Kubernetes; análisis de imágenes y de contenedores en vivo |
| **Código** | bandit, shellcheck, eslint y detección de secretos (gitleaks → trufflehog → semgrep → regex) |
| **Web** | TLS/SSL, cabeceras de seguridad, exposición (`.git`, `.env`, backups), API/CORS, Nuclei |
| **DNS** | SPF, DMARC, DKIM, DNSSEC, CAA y subdominios por Certificate Transparency |
| **Threat intel** | Shodan, VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX y Have I Been Pwned |
| **Scoring** | Score contextual 0-100 (A-F) con factor de exposición |
| **Compliance** | ENS, ISO 27001:2022, PCI-DSS v4.0 y CIS Controls v8, con aviso si baja |
| **Monitor** | Procesos y ficheros críticos en tiempo real (eBPF con bpftrace, o auditd) |
| **Integraciones** | SIEM (Wazuh, Elasticsearch, Splunk), Jira/ServiceNow, email/webhooks, AWX, agentes |

---

## Capturas

> Capturas de la interfaz actual tomadas sobre una instancia local con **datos de ejemplo ficticios** (red `10.10.0.0/24`, dominio `ejemplo-demo.es`). Se regeneran con `scripts/e2e/capturas.py`.

<img src="docs/img/capturas/dashboard.png" alt="Panel de inicio">

<p><img src="docs/img/capturas/login.png" alt="Login" width="420"> <img src="docs/img/capturas/movil.png" alt="Vista móvil" width="200"></p>

Menú de navegación (las secciones se agrupan en Red, Sistema, Web y Gestión):

<img src="docs/img/capturas/menu.png" alt="Menú de navegación">

<details>
<summary><b>Ver todas las secciones (19 capturas)</b></summary>

### Inicio

Score, hallazgos por severidad, dispositivos, cumplimiento y evolución del score a 30 días.

<img src="docs/img/capturas/dashboard.png" alt="Inicio">

### Red › Mi Red

Descubrimiento de dispositivos, auditoría SSH en paralelo y CVEs.

<img src="docs/img/capturas/network.png" alt="Red › Mi Red">

### Red › Subdominios

Enumeración por Certificate Transparency.

<img src="docs/img/capturas/subenum.png" alt="Red › Subdominios">

### Red › DNS Security

SPF, DMARC, DKIM, DNSSEC y CAA.

<img src="docs/img/capturas/dnssec.png" alt="Red › DNS Security">

### Red › Intel

IPs, dominios, hashes y emails en Shodan, VirusTotal, AbuseIPDB, GreyNoise, OTX y HIBP.

<img src="docs/img/capturas/intel.png" alt="Red › Intel">

### Sistema › Seguridad

Hardening del propio servidor con corrección automática.

<img src="docs/img/capturas/audit.png" alt="Sistema › Seguridad">

### Sistema › Malware

YARA, hashes, auditd, cron y webshells.

<img src="docs/img/capturas/malware.png" alt="Sistema › Malware">

### Sistema › Docker

Configuración de Docker y Kubernetes.

<img src="docs/img/capturas/docker.png" alt="Sistema › Docker">

### Sistema › Código

bandit, shellcheck, eslint y secretos.

<img src="docs/img/capturas/code.png" alt="Sistema › Código">

### Sistema › Servicios

nginx, apache, MySQL, PostgreSQL, Redis, MongoDB.

<img src="docs/img/capturas/services.png" alt="Sistema › Servicios">

### Web › TLS/SSL

Caducidad, autofirmados, protocolos y claves débiles.

<img src="docs/img/capturas/tls.png" alt="Web › TLS/SSL">

### Web › Cabeceras Web

HSTS, CSP, X-Frame-Options, cookies, fuga de información.

<img src="docs/img/capturas/webhdr.png" alt="Web › Cabeceras Web">

### Web › Exposición Web

.git, .env, copias de seguridad y métodos HTTP peligrosos.

<img src="docs/img/capturas/webexp.png" alt="Web › Exposición Web">

### Web › API / CORS

CORS, documentación de API expuesta, GraphQL.

<img src="docs/img/capturas/apisec.png" alt="Web › API / CORS">

### Web › Nuclei

Escáner por plantillas (CVEs y exposiciones).

<img src="docs/img/capturas/nuclei.png" alt="Web › Nuclei">

### Gestión › Historial

Todos los análisis con su score y comparación.

<img src="docs/img/capturas/history.png" alt="Gestión › Historial">

### Gestión › Monitor

Monitor eBPF/auditd en tiempo real y análisis de imágenes Docker.

<img src="docs/img/capturas/monitor.png" alt="Gestión › Monitor">

### Gestión › Informes

HTML, PDF, playbook Ansible, JSON para SIEM, compliance e importación de auditorías.

<img src="docs/img/capturas/reports.png" alt="Gestión › Informes">

### Gestión › Configuración

API keys, notificaciones, SIEM, ticketing, scheduler, usuarios, supresiones, 2FA, YARA, agentes, LDAP, cuarentena, SBOM, Ansible, mi cuenta (contraseña, sesiones y tokens de API), credenciales SSH, análisis programados, fixes remotos aplicados, registro de auditoría y organizaciones (multi-tenant).

<img src="docs/img/capturas/settings.png" alt="Gestión › Configuración">

</details>

---

## Requisitos

### Sistema
- **SO**: Linux x86_64 (Ubuntu 22.04/24.04, Debian 12/13, RHEL/Rocky/Alma 9+).
- **Python**: 3.11 o superior (solo para la instalación manual; la imagen Docker lo trae).
- **Privilegios**: varios análisis y las correcciones requieren `root` (detección de SO con nmap, `auditd`, monitor eBPF, fixes de hardening). La interfaz web puede ejecutarse sin root.
- **Red**: salida a internet para lo opcional (CVEs, plantillas de Nuclei, threat intelligence). Funciona en entornos aislados con cobertura reducida.

### Hardware

| | Mínimo | Recomendado |
|---|---|---|
| **CPU** | 2 vCPU | 4+ vCPU |
| **RAM** | 2 GB | 8 GB |
| **Disco** | 3 GB | 15+ GB SSD |

- Base (app + BD SQLite + logs): ~1 GB. **Plantillas de Nuclei**: ~1,5 GB adicionales.
- Lo que más consume es YARA sobre el sistema de ficheros y Nuclei con todas las plantillas. Para un homelab o PYME pequeña bastan 2 vCPU / 4 GB / 10 GB.

---

## Instalación

### Docker (un servidor, SQLite)

```bash
git clone https://github.com/jl-segurayuste/cyberhound-pro.git
cd cyberhound-pro
cp .env.example .env          # opcional: CH_PASSWORD, CH_HOST, API keys…
docker compose up -d
docker compose logs cyberhound | grep -i contraseña   # si no definiste CH_PASSWORD
```

Abre **https://localhost:8443** (certificado autofirmado: el navegador avisará). Usa la imagen que publica el CI (`ghcr.io/jl-segurayuste/cyberhound-pro:latest`); `docker compose build` construye una local con el código del repo.

- El contenedor usa la red del host (`network_mode: host`) para poder descubrir la LAN. Por defecto escucha solo en `127.0.0.1`; `CH_HOST=0.0.0.0` lo expone a la red.
- Todo lo persistente (configuración, BD, cuarentena, reglas YARA, certificado) vive en el volumen `/data`.
- `CH_PASSWORD` solo se usa al crear `/data/config.yaml` la primera vez. Después: `docker exec -it cyberhound cyberhound setup --config /data/config.yaml`.

### Producción (PostgreSQL + nginx + copias)

```bash
cp .env.example .env          # obligatorio: CH_PASSWORD y POSTGRES_PASSWORD; opcional CH_DOMAIN
docker compose -f docker-compose.production.yml up -d
```

| Servicio | Qué hace |
|---|---|
| `postgres` | PostgreSQL 16 en una red interna sin salida |
| `cyberhound` | La aplicación, con `CH_DB_URL` hacia PostgreSQL y solo accesible por nginx |
| `certs` | Genera un certificado autofirmado para nginx si no pones el tuyo en `docker/nginx/certs/` |
| `nginx` | TLS, HTTP→HTTPS y rate limit en `/login` y `/api/` (puertos `CH_HTTP_PORT`/`CH_HTTPS_PORT`) |
| `backup` | `pg_dump` al arrancar y cada 24 h; conserva las 30 últimas copias |

El rate limit de la aplicación ve la IP real del cliente (`CH_TRUSTED_PROXIES=nginx`).

### Manual (Linux, servicio systemd)

```bash
git clone https://github.com/jl-segurayuste/cyberhound-pro.git
cd cyberhound-pro
sudo bash install.sh                      # solo accesible desde este equipo
sudo bash install.sh --host 0.0.0.0       # accesible desde la red
sudo bash install.sh --postgres           # PostgreSQL local en lugar de SQLite
```

Instala en `/opt/cyberhound`, crea `/root/.cyberhound/config.yaml` con una contraseña aleatoria (la muestra una vez) y el servicio `cyberhound`. Probado en Ubuntu 24.04 y Debian 12. Para cambiar la contraseña: `sudo cyberhound setup --config /root/.cyberhound/config.yaml`.

---

## Corrección automática y deshacer

Los hallazgos con ⚡ se corrigen con un clic, en local o en el host remoto donde se encontraron:

| Categoría | Ejemplos |
|-----------|----------|
| SSH | PermitRootLogin no, PasswordAuthentication no, MaxAuthTries 4, permisos de las claves de host |
| Firewall | ufw / firewalld (antes de activar ufw abre SSH y el puerto de la web: no te deja fuera) |
| Kernel | `sysctl -w` + persistencia en `/etc/sysctl.d/99-cyberhound.conf` |
| Autenticación | pam_faillock, políticas de `login.defs`, bloquear cuentas sin contraseña |
| Sistema | core dumps, almacenamiento USB, Ctrl+Alt+Del, AppArmor, auditd, AIDE, NTP, umask, banners |
| Ficheros | world-writable, permisos de logs, `/etc/passwd` y `/etc/shadow`, sticky bit de `/tmp` |
| OpenSSH | actualización del paquete ante CVEs conocidos |

- **Deshacer** (fixes locales): cada fix guarda en un journal lo necesario para revertirlo (copia del fichero, permisos previos, estado del servicio o comando inverso) y el botón pasa a **↶ Deshacer**. Las instalaciones de paquetes se marcan como no reversibles: no se desinstala nada a ciegas.
- **Corrección remota**: el comando lo construye CyberHound a partir del hallazgo (nunca se ejecuta lo que devuelve el host auditado) y se lanza por SSH sin shell, con `sudo -n` si está disponible.
- **sshd**: la auditoría mira el valor efectivo (el primero que lee sshd, también en `sshd_config.d/*.conf`, sin contar los bloques `Match`) y el fix cambia todas las líneas que mandan, valida con `sshd -t` y comprueba que el valor efectivo queda bien; si no, deja los ficheros como estaban. Los scripts remotos funcionan con el Python 3.6 de RHEL 8.
- **Credenciales SSH guardadas** (Configuración › Credenciales SSH): un par de claves ed25519 que genera CyberHound (solo hay que añadir la clave pública a `authorized_keys` de cada equipo), una clave privada pegada o una contraseña. El secreto se guarda cifrado con una clave derivada del secreto de la instancia y de la organización, y la API nunca lo devuelve. Se eligen en el panel Red para auditar, corregir y deshacer, y son las que usan los análisis SSH programados. Un operador puede usarlas pero no verlas; crearlas o borrarlas es de administrador.
- **Deshacer** (fixes remotos): al aplicarlo, el host devuelve su estado anterior (la línea de `sshd_config`, el valor del sysctl, si el servicio estaba activo, los permisos del fichero, si ufw estaba apagado) y CyberHound guarda la acción inversa, validada porque viene del host. Se deshace desde el propio botón o desde **Configuración › Fixes remotos**, que lista los aplicados en la organización.

---

## Documentación

Todo el detalle está en [docs/REFERENCIA.md](docs/REFERENCIA.md):

- [Usuarios, roles y 2FA](docs/REFERENCIA.md#usuarios-roles-y-2fa) y [multi-tenant](docs/REFERENCIA.md#multi-tenant)
- [Funcionalidades](docs/REFERENCIA.md#funcionalidades): tiempo real, scoring, bastionado CCN-STIC y DISA STIG, threat intelligence
- [Arquitectura](docs/REFERENCIA.md#arquitectura)
- [Checks de hardening](docs/REFERENCIA.md#checks-de-hardening-31-checks) y [de Docker y Kubernetes](docs/REFERENCIA.md#checks-docker-y-kubernetes)
- [API REST y WebSocket](docs/REFERENCIA.md#api-rest-y-websocket)
- [Seguridad implementada](docs/REFERENCIA.md#seguridad-implementada) y [política de seguridad](SECURITY.md)
- [Integraciones](docs/REFERENCIA.md#integraciones) y [configuración](docs/REFERENCIA.md#configuración)
- [Tests](docs/REFERENCIA.md#tests) y [herramientas del sistema recomendadas](docs/REFERENCIA.md#herramientas-del-sistema-recomendadas)
- [Manual de uso](docs/MANUAL-DE-USO.md), [cambios por versión](CHANGELOG.md) y [cómo contribuir](CONTRIBUTING.md)

---

## Ideas para futuras versiones

- **ML scoring**: modelo entrenado con el histórico para priorizar mejor.
- **App móvil nativa** con notificaciones push reales.
- **Marketplace de reglas YARA** con actualización automática.
- **Exportación a Elastic Security**: timeline de incidentes y reglas de correlación.

---

## Licencia

AGPL-3.0 — ver [LICENSE](LICENSE). Todo el código y todas las funciones están bajo esa licencia, sin ediciones ni limitaciones de pago. Copyright © 2026 José Luis Segura Yuste.

*Desarrollado para hacer la ciberseguridad accesible a las PYMEs*
