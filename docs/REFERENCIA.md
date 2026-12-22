# CyberHound Pro: referencia

Detalle de todo lo que hace CyberHound Pro. Para qué sirve, cómo se instala y cómo se corrige y se deshace, en el [README](../README.md); el uso diario, en el [manual](MANUAL-DE-USO.md).

## Índice

- [Usuarios, roles y 2FA](#usuarios-roles-y-2fa)
- [Multi-tenant](#multi-tenant)
- [Funcionalidades](#funcionalidades)
- [Arquitectura](#arquitectura)
- [Checks de hardening (31 checks)](#checks-de-hardening-31-checks)
- [Checks Docker y Kubernetes](#checks-docker-y-kubernetes)
- [API REST y WebSocket](#api-rest-y-websocket)
- [Seguridad implementada](#seguridad-implementada)
- [Integraciones](#integraciones)
- [Configuración](#configuración)
- [Tests](#tests)
- [Herramientas del sistema recomendadas](#herramientas-del-sistema-recomendadas)

---

## Usuarios, roles y 2FA

El administrador de `config.yaml` (`auth.username`) siempre es admin. Desde **Configuración › Usuarios** se crean más, con uno de estos roles:

| Rol | Puede |
|---|---|
| `viewer` | Ver todo (panel, historial, informes) |
| `operator` | Lo anterior + lanzar análisis y aplicar correcciones |
| `admin` | Lo anterior + configuración, usuarios y supresiones |

El servidor aplica los permisos en cada petición; la interfaz desactiva lo que el rol no permite. Un admin no puede quitarse su propio rol ni desactivarse. Cada usuario puede activar **2FA (TOTP)** con códigos de recuperación de un solo uso; para desactivarlo hace falta un código válido.

En **Configuración › Mi cuenta** cada usuario:

- **Cambia su contraseña**; sus demás sesiones se cierran.
- **Ve sus sesiones abiertas** (última actividad, IP, navegador) y cierra las que no reconozca. Las sesiones viven en la base de datos: al salir, cambiar la contraseña o desactivar al usuario dejan de valer al momento, aunque alguien haya copiado la cookie. Un admin puede cerrar todas las de otro usuario (`DELETE /api/users/{usuario}/sessions`).
- **Crea tokens de API** para scripts y CI (`Authorization: Bearer cht_…`), con rol (nunca por encima del suyo) y caducidad. Solo se muestran al crearlos (se guarda su hash) y no sirven para gestionar credenciales: contraseña, 2FA, sesiones ni otros tokens.

**Configuración › Auditoría** (admin) muestra el registro de la organización con filtros por acción, usuario, texto y fallos: inicios de sesión y sus fallos, cambios de usuarios, contraseñas, 2FA, tokens, fixes remotos, programaciones y configuración.

---

## Multi-tenant

Para un MSP o una instancia compartida: varias organizaciones **aisladas** en un solo CyberHound. Se activa con

```yaml
multi_tenant:
  enabled: true
```

y se gestionan en **Configuración › Organizaciones** (alta con su primer administrador, redes y dominios permitidos, nueva clave de agente, baja).

- **Datos separados**: cada organización tiene su propia base de datos (un fichero SQLite en `<dir de la BD>/tenants/<slug>.db` o un esquema `tenant_<slug>` en PostgreSQL): escaneos, hallazgos, activos, supresiones, usuarios, 2FA y agentes. La organización "Plataforma" es la BD de siempre, así que activarlo no mueve datos.
- **Login por organización**: el formulario pide la organización (o la toma del subdominio, `acme.cyberhound.ejemplo-demo.es`). La sesión queda ligada a ella y no se puede cambiar.
- **Superadmin**: el admin de `config.yaml` (organización vacía en el login) gestiona las organizaciones y puede ver cualquiera con el selector de la cabecera.
- **Ámbito de análisis**: cada organización solo puede analizar las redes, IPs y dominios que el superadmin le permite (un dominio incluye sus subdominios); sin ámbito no puede lanzar análisis activos. Se comprueba en cada análisis, en el descubrimiento de red, LDAP, los fixes remotos y los programados. Un dominio permitido que resuelve a una IP interna fuera del ámbito se rechaza, para que no sirva de puente a la red del servidor. Una organización tampoco puede usar las claves SSH del servidor (ni sus ficheros ni las que asyncssh probaría por defecto): entra con su contraseña o con sus credenciales SSH guardadas.
- **Integraciones propias**: cada organización configura su correo, webhook, SIEM y Jira/ServiceNow, y recibe solo sus avisos. Sus destinos deben ser públicos o estar en su ámbito (se comprueba al guardar y antes de cada envío).
- **Reservado a la plataforma**: lo que actúa sobre el propio servidor o es configuración global (auditoría local, malware, Docker, servicios, código, fixes locales, cuarentena, YARA, SBOM, monitor, Ansible, scheduler de la plataforma, API keys de threat intel, modo agente). Una organización usa los análisis de red, web, DNS, intel, SSH remoto, LDAP, importación y sus propios análisis programados.
- **Agentes**: cada organización tiene su clave de agente (la ve su admin en Configuración › Agentes); sus informes solo llegan a ella.
- **Baja**: corta al momento sesiones y clave de agente y **archiva** sus datos (no se borran). Si se vuelve a crear el mismo identificador, empieza vacío.
- Los análisis de una organización salen desde el servidor de la plataforma. El ámbito decide qué puede pedir; el firewall del servidor sigue siendo la última barrera.

<p><img src="img/capturas/organizaciones.png" alt="Configuración › Organizaciones" width="640"> <img src="img/capturas/login-organizacion.png" alt="Login con organización" width="300"></p>

---

## Funcionalidades

### Panel de actividad en tiempo real

Cada hallazgo aparece conforme se detecta (WebSocket), con barra de progreso por análisis y contadores por severidad. El panel se abre solo ante un hallazgo crítico y la red se revisa cada 15 minutos en busca de dispositivos nuevos.

### Análisis en paralelo

Se pueden lanzar varios a la vez (red mientras corre Docker, malware en segundo plano…), cada uno con su progreso.

### Scoring contextual (0-100)

| Factor | Impacto |
|--------|---------|
| Categoría | `docker/escape` ×2.0, `ssh` y `firewall` ×1.5, `network` ×1.4, `updates` ×0.7… |
| Exposición | Expuesto a internet ×1.4, servidor web ×1.2 |
| Corrección automática disponible | ×0.75 (el riesgo es manejable) |
| Acumulación | Cada hallazgo repetido de la misma categoría pesa ×0.8 respecto al anterior |
| Bonus | +2 firewall bien, +2 SSH bien, +1 autenticación bien |

Grados: **A** (≥90) · **B** (≥75) · **C** (≥60) · **D** (≥40) · **F** (<40)

La corrección automática y cómo se deshace está en el [README](../README.md#corrección-automática-y-deshacer).

### Bastionado CCN-STIC y DISA STIG

En el panel **Red**, *Bastionado de servidores Linux* audita uno o varios servidores por SSH con los perfiles oficiales de SCAP Security Guide: **CCN-STIC** básico, intermedio o avanzado (guía CCN-STIC-610A22 del Centro Criptológico Nacional, la de referencia para el ENS; RHEL 9 y derivadas) o **DISA STIG** (RHEL 8 y 9 y derivadas). No reimplementa las reglas: ejecuta `oscap` en el propio servidor con el contenido de su versión, como recomienda Red Hat.

- **Requisitos en el servidor**: `openscap-scanner` y `scap-security-guide` (`dnf install openscap-scanner scap-security-guide`), y que el usuario SSH pueda usar `sudo` sin contraseña.
- **Resultado**: un hallazgo por regla que falla (en DISA STIG con su categoría CAT I, II o III) y un resumen con el porcentaje de cumplimiento. Cuentan para el cumplimiento ENS (op.exp.2, configuración de seguridad), PCI-DSS y CIS.
- **Corrección regla a regla**: con la corrección oficial de SSG para esa regla y solo esa (si no se puede aislar exactamente su bloque del script de SSG, no se ejecuta nada). Antes se guarda `/etc` y después se vuelve a evaluar la regla. Se puede **deshacer**: se restauran los ficheros de `/etc` que cambió y se borran los que creó; los paquetes, servicios y valores aplicados en caliente no se deshacen.
- Las reglas que pueden dejar sin acceso de administración (SSH, PAM, contraseñas, cortafuegos, sudo, políticas de cifrado, FIPS, arranque, SELinux) **piden confirmación** antes de aplicarse.

### Threat intelligence

Busca IPs, dominios, hashes (MD5/SHA1/SHA256) o emails en las fuentes con API key configurada, o analiza de golpe las IPs del último escaneo de red. Cada respuesta se traduce en hallazgos con severidad (p. ej. AbuseIPDB ≥75 % → crítico, CVEs en Shodan, detecciones de VirusTotal, pulsos de OTX, brechas de HIBP).

### Más

- **Cuarentena**: aparta un fichero sospechoso a `<datos>/quarantine/` ofuscado (XOR, no es cifrado: evita que se ejecute o que el antivirus lo vuelva a detectar) y permite restaurarlo verificando su SHA-256. Un operador solo puede aislar los que haya señalado un análisis de malware de este servidor; un administrador, cualquiera que no sea esencial.
- **SBOM**: CycloneDX 1.4 y SPDX 2.3 de paquetes pip/npm/del sistema, con diferencias entre versiones.
- **Compliance**: cumplimiento de ENS, ISO 27001, PCI-DSS y CIS a partir de los hallazgos, en el informe PDF y con aviso si baja de un día a otro.
- **Informes**: HTML, PDF, JSON y playbook de Ansible con las correcciones.
- **Playbook de remediación (Ansible)**: un play por host (los hallazgos remotos en el host donde se encontraron) con el mismo catálogo que los fixes de CyberHound, en módulos FQCN y sin texto del hallazgo dentro de las tareas. Lo que no se puede automatizar va como comentario al principio. En sshd cambia la sección global y los `sshd_config.d/*.conf` (sshd usa el primer valor), valida con `sshd -t` y no toca los bloques `Match`. Se descarga desde Informes o se ejecuta desde Configuración › Ansible (en local solo con los hallazgos del propio servidor) o en AWX.
- **Importación**: Nessus, OpenSCAP/XCCDF (RHEL STIG/CIS), CSV y JSON.
- **Supresiones**: patrones de falsos positivos con motivo y caducidad.
- **Análisis programados** (Configuración › Programados): red, auditoría SSH, cabeceras web, exposición, API/CORS, TLS, DNS, subdominios o Nuclei a la hora y los días elegidos (los de SSH, con una credencial SSH guardada; la de red con credencial audita además por SSH los equipos que encuentra), para la plataforma o para cada organización dentro de su ámbito. Se pueden lanzar a mano, pausar y borrar; los críticos avisan por las notificaciones de quien los programó. Aparte, el scheduler de la plataforma hace la auditoría diaria, el malware semanal y la red diaria del propio servidor.
- **Explicación con IA**: un LLM local (Ollama) explica un hallazgo en lenguaje llano (opcional).

---

## Arquitectura

```
cyberhound/
├── __init__.py              # __version__ (única fuente de la versión)
├── __main__.py              # CLI: web / setup / version
├── api/
│   ├── server.py            # aiohttp: estado, registro de rutas y arranque
│   ├── common.py            # middlewares (CSP, tenant, RBAC, métricas) y permisos por ruta
│   ├── handlers/            # endpoints por área: scans, fixes, data, accounts, schedules, config, platform
│   └── routes/intel_routes.py
├── core/
│   ├── auth.py              # login, JWT, 2FA, rate limit del login
│   ├── security.py          # validación de entradas, IP real tras proxies, CSRF/origen, TLS
│   ├── passwords.py         # PBKDF2-HMAC-SHA256
│   ├── totp.py              # 2FA TOTP (secreto cifrado en la BD) y códigos de recuperación
│   ├── config.py · paths.py # YAML + variables de entorno · directorio de datos (CH_DATA_DIR)
│   ├── database.py          # SQLite (WAL)
│   ├── database_pg.py       # PostgreSQL (asyncpg), misma interfaz
│   ├── multitenancy.py      # tenants, BD por tenant y enrutado por petición
│   ├── scope.py             # ámbito de análisis de cada organización
│   ├── integrations.py      # notificaciones/SIEM/ticketing por organización, con control de destinos
│   ├── accounts_db.py       # sesiones, tokens de API y auditoría (SQLite y PostgreSQL)
│   ├── schedules.py · remote_fixes.py   # análisis programados · fixes remotos que se pueden deshacer
│   ├── ssh_credentials.py   # credenciales SSH guardadas (cifradas por organización)
│   ├── ssh_host_keys.py     # claves de host SSH conocidas (TOFU)
│   ├── sshd_config.py       # configuración efectiva de sshd (también viaja en los scripts remotos)
│   ├── scoring.py · scheduler.py · notifications.py · siem.py · ticketing.py
│   ├── agent.py · rollback.py · quarantine.py · ebpf_monitor.py · llm.py
│   ├── ansible_integration.py · openapi.py · executor.py · logging.py · models.py
├── scanners/                # hardening, network, ssh_audit, malware, docker_scan, kubernetes_scan,
│                            # docker_image_scan, runtime_scan, code, secrets, services_audit, tls_scan,
│                            # web_headers, web_exposure, api_security, dns_security, subdomain_enum,
│                            # nuclei_scan, intel, ldap_audit, scap_baseline (CCN-STIC / DISA STIG),
│                            # compliance, sbom, audit_import,
│                            # reports, pdf_report
└── ui/static/               # SPA: index.html, js/ (por áreas, en orden de carga), style.css (sin JS en línea), Swagger
```

---

## Checks de hardening (31 checks)

⚡ = corrección automática.

### SSH (`/etc/ssh/sshd_config`)
| ID | Verifica | Fix |
|----|---------|-----|
| `ssh_PermitRootLogin` · `ssh_PasswordAuthentication` · `ssh_PermitEmptyPasswords` · `ssh_X11Forwarding` | Valores inseguros | ⚡ |
| `ssh_MaxAuthTries` | MaxAuthTries > 4 | ⚡ |
| `ssh_protocol1` | Protocol 1 activo | ⚡ |
| `ssh_hostkey_perm_*` | Claves de host con permisos distintos de 600 | ⚡ |
| `openssh_cve_*` | Versión de OpenSSH con CVEs conocidos | ⚡ actualizar |

### Firewall y red
| ID | Verifica | Fix |
|----|---------|-----|
| `fw_ufw_inactive` · `fw_firewalld_inactive` | Firewall instalado pero inactivo | ⚡ |
| `fw_none` | Sin firewall | manual |
| `kernel_*` | 10 parámetros: ip_forward, send_redirects, accept_source_route, ASLR, SYN cookies, log_martians, rp_filter, dmesg_restrict, perf_event_paranoid, IPv6 | ⚡ |
| `svc_listen_all_*` | Bases de datos/cachés escuchando en 0.0.0.0 | manual |
| `ipv6_enabled_unused` | IPv6 activo sin uso | manual |

### Autenticación y cuentas
| ID | Verifica | Fix |
|----|---------|-----|
| `no_pam_faillock` | Sin bloqueo por intentos fallidos | ⚡ |
| `login_defs_*` | PASS_MAX_DAYS, PASS_MIN_DAYS, PASS_WARN_AGE, LOGIN_RETRIES | ⚡ |
| `empty_password_*` | Cuentas sin contraseña | ⚡ bloquear |
| `duplicate_uid0_*` | UID 0 en una cuenta que no es root | manual |
| `sudoers_nopasswd_*` | NOPASSWD en sudoers | manual |
| `passwd_perm_*` | Permisos excesivos en `/etc/passwd` o `/etc/shadow` | ⚡ |
| `grub_no_password` | GRUB sin contraseña | manual |

### Sistema
| ID | Verifica | Fix |
|----|---------|-----|
| `svc_*` | Servicios inseguros activos (telnet, rsh, rlogin, finger, talk, tftp, xinetd, nis) | ⚡ desactivar |
| `no_auditd` · `auditd_inactive` | auditd ausente o parado | ⚡ |
| `no_aide` · `aide_db_missing` | Sin AIDE o sin su base de datos | ⚡ |
| `apparmor_inactive` | AppArmor inactivo | ⚡ |
| `core_dumps_enabled` · `usb_storage_enabled` · `ctrlaltdel_enabled` | Core dumps, USB, Ctrl+Alt+Del | ⚡ |
| `no_unattended_upgrades` | Sin actualizaciones automáticas | ⚡ |
| `no_ntp` | Sin NTP/chrony | ⚡ |
| `umask_insecure_*` | umask permisivo | ⚡ |
| `no_banner_*` | Banners de login vacíos | ⚡ |
| `cron_unrestricted` · `cron_no_restriction` · `at_no_restriction` | cron/at sin restringir | manual |
| `log_perm_*` | Logs legibles por todos | ⚡ |
| `ww_*` | Ficheros world-writable | ⚡ |
| `tmp_*` | `/tmp` y `/var/tmp` sin noexec/nosuid | manual |
| `tmp_no_sticky_bit` | `/tmp` sin sticky bit | ⚡ |

---

## Checks Docker y Kubernetes

### Docker (7 checks)
| Check | Severidad | Descripción |
|-------|-----------|-------------|
| Contenedores como root | High | Sin `User` definido |
| Privilegiados / capacidades | Critical | `--privileged` o capacidades peligrosas |
| `docker.sock` montado | Critical | Control total del host desde el contenedor |
| Secretos en variables de entorno | High | Credenciales en `Env` |
| Montajes peligrosos | Critical | `/etc`, `/proc`, `/`… del host |
| Imágenes antiguas | Medium | Más de 90 días sin actualizar |
| CVEs en imágenes | Critical/High | Con Trivy |

### Kubernetes (11 checks vía kubectl)
Pods como root, contenedores privilegiados, ClusterRoles con `*`, token de ServiceAccount montado, namespaces sin NetworkPolicy, contenedores sin límites, imágenes `:latest`, secretos en variables, hostPath peligrosos, versión de Kubernetes con CVEs y namespaces sin Pod Security Admission.

---

## API REST y WebSocket

La referencia completa está en **`/api/docs`** (Swagger UI, servida por la propia instancia) y en `/api/openapi.json`: todas las rutas están documentadas (un test lo comprueba). Autenticación: la cookie de sesión del navegador o `Authorization: Bearer <token>` (un token de API `cht_…` de Configuración › Mi cuenta, o el JWT de la sesión); los agentes usan `Authorization: AgentKey <clave>`.

### Endpoints principales

| Método | Ruta | Descripción |
|--------|------|-------------|
| `POST` | `/login` | Inicio de sesión (formulario con CSRF; luego código 2FA si está activo) |
| `GET` | `/health` | Healthcheck (sin autenticación) |
| `GET` | `/api/me` | Usuario, rol, permisos y organización de la sesión |
| `GET` | `/api/dashboard` | Datos del panel |
| `GET` | `/api/history` · `/api/history/{scan_id}` · `/api/history/{scan_id}/compare` | Historial, detalle y comparación |
| `GET` | `/api/score/trend` · `/api/score/detail` | Tendencia y desglose del score |
| `GET` · `POST` | `/api/assets` · `/api/assets/{ip}/authorize` | Inventario de dispositivos |
| `GET` · `POST` · `DELETE` | `/api/suppressions` | Falsos positivos |
| `GET` · `POST` · `PATCH` · `DELETE` | `/api/users` · `/api/users/{usuario}/sessions` | Usuarios y cerrar todas sus sesiones |
| `POST` | `/api/me/password` | Cambiar la propia contraseña |
| `GET` · `POST` · `DELETE` | `/api/sessions` · `/api/sessions/revoke-others` · `/api/sessions/{id}` | Mis sesiones |
| `GET` · `POST` · `DELETE` | `/api/tokens` · `/api/tokens/{id}` | Tokens de API |
| `GET` | `/api/audit` | Registro de auditoría (`action`, `user`, `q`, `failures`, `limit`) |
| `POST` | `/api/fix/local` · `/api/fix/remote` · `/api/rollback/local` | Corregir y deshacer (local) |
| `GET` · `POST` | `/api/fix/remote/history` · `/api/fix/remote/undo` | Fixes remotos aplicados y deshacerlos |
| `GET` · `POST` · `PATCH` · `DELETE` | `/api/schedules` · `/api/schedules/{id}` · `/api/schedules/{id}/run` | Análisis programados |
| `GET` · `POST` · `PATCH` · `DELETE` | `/api/config/ssh-credentials` · `/api/config/ssh-credentials/{id}` | Credenciales SSH guardadas (nunca devuelve el secreto) |
| `GET` · `DELETE` | `/api/config/ssh-host-keys` · `/api/config/ssh-host-keys/{host}/{puerto}` | Claves de host SSH conocidas |
| `POST` | `/api/report/{html\|ansible\|json}` · `/api/report/pdf` | Informes |
| `POST` · `GET` | `/api/intel/scan` · `/api/intel/lookup` | Threat intelligence |
| `GET` · `POST` | `/api/config/{keys\|notifications\|siem\|ticketing\|agent}` | Configuración |
| `GET` · `POST` · `PATCH` · `DELETE` | `/api/tenants` | Organizaciones y su ámbito (`allowed_targets`) (multi-tenant, superadmin) |
| `GET` | `/metrics` | Métricas Prometheus (sin sesión solo desde el propio host) |

### Tareas WebSocket (`/ws`)

```json
{ "task": "audit" }
{ "task": "malware", "skip": ["hash"], "web_roots": ["/var/www"] }
{ "task": "network", "networks": "192.168.1.0/24", "ssh_audit": true }
{ "task": "ssh", "hosts": "192.168.1.10,192.168.1.20", "ssh_user": "root" }
{ "task": "ssh", "hosts": "192.168.1.10", "ssh_credential": "0a1b2c3d" }
{ "task": "scap", "hosts": "192.168.1.10", "profile": "ccn_intermediate", "ssh_credential": "0a1b2c3d" }
{ "task": "docker", "scan_images_cve": true, "scan_k8s": true }
{ "task": "code", "path": "/var/www/html" }
{ "task": "services" }
{ "task": "intel", "target": "203.0.113.7", "modules": ["shodan", "virustotal"] }
{ "task": "tls", "targets": ["www.ejemplo-demo.es"] }
{ "task": "web_headers", "urls": ["https://www.ejemplo-demo.es"] }
{ "task": "web_exposure", "urls": ["https://www.ejemplo-demo.es"] }
{ "task": "api_security", "urls": ["https://api.ejemplo-demo.es"] }
{ "task": "nuclei", "urls": ["https://www.ejemplo-demo.es"], "severities": ["high", "critical"] }
{ "task": "dns", "domains": ["ejemplo-demo.es"] }
{ "task": "subdomain_enum", "domains": ["ejemplo-demo.es"] }
```

---

## Seguridad implementada

### Autenticación y sesión
- Contraseñas con **PBKDF2-HMAC-SHA256** (600 000 iteraciones, sal aleatoria); los hashes SHA-256 antiguos se migran al iniciar sesión.
- **JWT HS256** con secreto persistente en `config.yaml` (0600), en cookie `HttpOnly` + `SameSite=Strict` + `Secure` con HTTPS.
- **2FA TOTP** con anti-repetición; el secreto se guarda **cifrado** (Fernet, clave derivada del secreto de la instancia) y los códigos de recuperación como hash. El token intermedio "falta el código" nunca vale como sesión.
- **Sesiones revocables**: cada JWT lleva el id de una sesión guardada en la BD, que se comprueba en cada petición; salir, cambiar la contraseña o desactivar al usuario la invalidan al momento.
- **Tokens de API** con hash SHA-256 en la BD, rol tope y caducidad; con un token no se gestionan credenciales.
- **Roles** (viewer/operator/admin) aplicados por middleware en cada petición; usuarios desactivados pierden la sesión al instante.
- **Rate limiting del login**: 5 intentos en 15 min → bloqueo de 15 min, luego 1 h y 24 h. Detrás de un proxy inverso (`server.trusted_proxies`) usa la IP real del cliente; sin él, ignora `X-Forwarded-For` (no se puede falsear). Localhost nunca se bloquea.

### Peticiones
- **CSRF**: doble envío (cookie + campo) en el formulario de login; las escrituras en `/api/*` que un navegador marque como de otro origen (`Sec-Fetch-Site` / `Origin`, también otro subdominio) se rechazan.
- **CSP con nonce** por petición y `script-src-attr 'none'`: la interfaz no usa JS en línea (eventos delegados con `data-on-*`), así que ni un atributo inyectado ejecuta código.
- `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store`.
- Entradas validadas: lista blanca de tareas WS, IPs con `ipaddress`, redes de como mucho /16 (máx. 5 por petición), máx. 50 hosts por análisis, rutas sin traversal, indicadores de intel validados antes de usarlos en URLs.
- Informes HTML con todo escapado: los títulos de hallazgos pueden venir de webs o agentes de terceros.

### Ejecución
- Ningún `shell=True` ni `os.system`. La corrección remota no ejecuta texto que venga del host auditado: construye la acción desde el id del hallazgo, la pasa como dato y el script remoto va por stdin (nada en `/tmp` que otro usuario pueda sustituir antes del `sudo`).
- **Claves de host SSH verificadas (TOFU)**: la primera conexión a cada equipo guarda su clave y las siguientes tienen que presentar la misma; si cambia no se conecta, así que un equipo suplantado no recibe la contraseña ni el script. Las claves conocidas se ven y se olvidan en Configuración › Credenciales SSH.
- Un hallazgo de otro host no se puede corregir en local por error (tampoco con el playbook de Ansible en modo local), y el fix remoto se aplica en el host del hallazgo, no en el que diga la petición.
- Los playbooks de Ansible se construyen como datos y se vuelcan con el `SafeDumper` de PyYAML: el título, la remediación o el id que manda un host auditado nunca acaban en una tarea (ni como comando ni como plantilla `{{ }}`, que Ansible evaluaría en la máquina de control).

### TLS
- Certificado RSA 4096 autofirmado en el primer arranque (o el tuyo con `server.tls_cert`/`tls_key`), TLS 1.2+ y cifrados modernos.

### Auditoría
`<log_dir>/security_audit.log`: logins (con la IP real), fallos de permisos, fixes aplicados y análisis lanzados. Además, cada organización tiene su registro en la BD (`audit_events`), consultable desde **Configuración › Auditoría** o `/api/audit`.

---

## Integraciones

| Integración | Detalle |
|---|---|
| **Wazuh** | UDP al agente (1514) o API del manager; decoders y reglas en [`wazuh/`](../wazuh/) |
| **Elasticsearch** | Índice configurable (`cyberhound-findings`), API key o usuario/contraseña |
| **Splunk** | HTTP Event Collector, índice y sourcetype configurables |
| **Jira / ServiceNow** | Un ticket por hallazgo **nuevo** por encima del umbral (sin duplicar a diario) |
| **Por organización** | En multi-tenant, correo, webhook, SIEM y ticketing son de cada organización |
| **Email / webhooks** | SMTP con TLS; Slack, Teams o Discord por webhook |
| **AWX / Tower** | Lanza playbooks de remediación |
| **Agentes** | Otros servidores con CyberHound en modo `agent` envían sus hallazgos a un `manager` |
| **Prometheus** | `/metrics` |
| **Ollama** | LLM local para explicar hallazgos (`OLLAMA_URL`, `CYBERHOUND_LLM_MODEL`) |

---

## Configuración

`config.yaml` (por defecto en `~/.cyberhound/`, en Docker `/data/config.yaml`). Las variables de entorno mandan sobre el fichero. Lo que se cambia desde la interfaz se guarda en ese mismo fichero.

```yaml
auth:
  mode: jwt                 # jwt | basic | none (none: solo desde localhost)
  username: admin
  password_hash: "…"        # lo escribe 'cyberhound setup'
  secret: "…"               # se genera solo
  token_ttl_hours: 8

server:
  host: 127.0.0.1           # seguro por defecto; 0.0.0.0 para exponer en la red
  port: 8443
  tls_cert: null            # null = autofirmado
  tls_key: null
  trusted_proxies: []       # IP, CIDR o nombre del proxy inverso (p. ej. ["10.0.0.5"])

db_path: ~/.cyberhound/cyberhound.db
db_url: ""                  # postgresql://usuario:clave@host:5432/bd (vacío = SQLite)

multi_tenant:
  enabled: false

scan:
  ssh_key_path: ~/.ssh/id_ed25519
  ssh_default_user: root
  ssh_concurrency: 5

scheduler:
  enabled: true
  audit_hour: 2             # auditoría diaria 02:00
  malware_day: 0            # malware los lunes (0 = lunes) a las 03:00
  malware_hour: 3
  network_hour: 4           # red diaria 04:00

notifications:
  email_enabled: false
  smtp_host: smtp.gmail.com
  min_level: warning        # info | warning | critical

siem:
  wazuh_enabled: false
  elk_enabled: false
  splunk_enabled: false
  min_severity: medium
```

Para cambiar la contraseña o el puerto: `cyberhound setup` (asistente) o `printf '%s\n' "$CLAVE" | cyberhound setup --password-stdin`.

### Variables de entorno

| Variable | Descripción |
|----------|-------------|
| `CH_DATA_DIR` | Directorio de datos persistentes (config, BD, cuarentena, reglas YARA, certificado). Docker: `/data` |
| `CH_DB_URL` | URL de PostgreSQL (si no, SQLite) |
| `CH_HOST` · `CH_PORT` | Interfaz y puerto (Docker) |
| `CH_USERNAME` · `CH_PASSWORD` | Usuario y contraseña del primer arranque (Docker; vacía = se genera) |
| `CH_SECRET` | Secreto de las sesiones JWT |
| `CH_TRUSTED_PROXIES` | Proxies inversos de confianza (IP, CIDR o nombre, separados por comas) |
| `CH_TLS_DIR` | Dónde guardar el certificado autofirmado (por defecto `/etc/cyberhound/tls` si se puede escribir; si no, `<datos>/tls`; Docker: `/data/tls`) |
| `CH_OUTBOUND_CA_FILE` | CA o certificado autofirmado (PEM) en el que confiar al enviar al SIEM o al manager de agentes |
| `CH_OUTBOUND_TLS_INSECURE` | `true` = no verificar esos certificados (la clave del SIEM o del agente queda expuesta en la red) |
| `SHODAN_API_KEY` · `VT_API_KEY` · `ABUSEIPDB_KEY` · `GREYNOISE_KEY` · `OTX_KEY` · `HIBP_API_KEY` | Threat intelligence |
| `CH_SMTP_PASSWORD` · `CH_WEBHOOK_URL` | Notificaciones |
| `CH_WAZUH_URL` · `CH_WAZUH_USER` · `CH_WAZUH_PASS` | API de Wazuh |
| `CH_ELK_API_KEY` · `CH_ELK_PASS` · `CH_SPLUNK_TOKEN` | Elasticsearch y Splunk |
| `CH_JIRA_TOKEN` · `CH_SERVICENOW_PASS` | Ticketing |
| `CH_AGENT_KEY` | Clave de los agentes |
| `CH_SSH_KEY` | Clave SSH privada (contenido) para el contenedor |
| `OLLAMA_URL` · `CYBERHOUND_LLM_MODEL` | LLM local |
| `POSTGRES_PASSWORD` · `CH_DOMAIN` · `CH_HTTP_PORT` · `CH_HTTPS_PORT` | Compose de producción |

Los secretos que llegan por entorno no se copian al fichero.

---

## Tests

**778 tests** en 60 ficheros (`tests/test_*.py`), que el CI ejecuta en Python 3.11, 3.12, 3.13, 3.14 y 3.15 y otra vez contra PostgreSQL 16, además de una ejecución semanal.

```bash
pip install -e ".[test]"
pytest tests/                                              # SQLite
CH_DB_URL=postgresql://usuario:clave@host:5432/bd pytest tests/   # la misma suite contra PostgreSQL
```

Además de las pruebas unitarias hay tests de extremo a extremo sobre la aplicación real (login con 2FA, roles, aislamiento entre organizaciones, correcciones, threat intel) y de coherencia: toda ruta está en OpenAPI, los permisos de la interfaz coinciden con los del servidor y la versión sale de un único sitio.

### Batería E2E en navegador

[`scripts/e2e/`](../scripts/e2e/) levanta instancias de demo con datos ficticios y las recorre con Chromium: los 19 paneles en escritorio, tablet y móvil (scroll y desbordamiento), cada botón y control, los roles, el multi-tenant y la API con análisis reales contra objetivos controlados (una web y un servidor SSH locales). Ver su [README](../scripts/e2e/README.md).

---

## Herramientas del sistema recomendadas

| Herramienta | Para qué | Instalación |
|-------------|---------|-------------|
| `nmap` | Red, detección de SO, CVEs | `sudo apt install nmap` |
| `arp-scan` | Descubrimiento LAN | `sudo apt install arp-scan` |
| `nuclei` | Plantillas (CVEs, exposiciones) | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei/releases) + `nuclei -update-templates` |
| `trivy` | CVEs en imágenes Docker | [aquasecurity.github.io/trivy](https://aquasecurity.github.io/trivy/) |
| `kubectl` | Kubernetes | [kubernetes.io/docs](https://kubernetes.io/docs/tasks/tools/) |
| `gitleaks` · `semgrep` | Secretos y análisis multilenguaje | [gitleaks](https://github.com/gitleaks/gitleaks/releases) · `pip install semgrep` |
| `shellcheck` · `bandit` | Bash y Python | `sudo apt install shellcheck` · `pip install bandit` |
| `auditd` · `bpftrace` | Monitor en tiempo real | `sudo apt install auditd bpftrace` |
