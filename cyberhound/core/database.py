"""
Capa de persistencia SQLite para CyberHound Pro.

Tablas:
  scans        — histórico de ejecuciones (tipo, timestamp, duración, score)
  findings     — hallazgos de cada scan
  assets       — inventario persistente de dispositivos de red
  suppressions — falsos positivos suprimidos por el usuario
  users        — gestión de usuarios con roles
  notifications— cola de notificaciones pendientes de enviar
"""
from __future__ import annotations

import fnmatch
import json
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import aiosqlite

from cyberhound.core.accounts_db import SQLITE_ACCOUNTS, AccountsMixin
from cyberhound.core.logging import get_logger
from cyberhound.core.models import Finding
from cyberhound.core.paths import DATA_DIR
from cyberhound.core.remote_fixes import REMOTE_FIXES_TABLE, RemoteFixesMixin
from cyberhound.core.schedules import SCHEDULES_TABLE, SchedulesMixin
from cyberhound.core.ssh_credentials import SSH_CREDENTIALS_TABLE, SSHCredentialsMixin
from cyberhound.core.ssh_host_keys import SSH_HOST_KEYS_TABLE, SSHHostKeysMixin

logger = get_logger("database")

DB_VERSION = 9

# Migraciones incrementales — se aplican en orden sobre BDs existentes
MIGRATIONS: list[tuple[int, str]] = [
    (2, """
        ALTER TABLE scans ADD COLUMN triggered_by TEXT DEFAULT 'manual';
    """),
    (3, """
        ALTER TABLE findings ADD COLUMN source_host TEXT DEFAULT '';
        ALTER TABLE findings ADD COLUMN fixed_at TEXT;
        ALTER TABLE findings ADD COLUMN fixed_by TEXT;
    """),
    (4, """
        ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0;
        ALTER TABLE users ADD COLUMN totp_secret TEXT;
        ALTER TABLE users ADD COLUMN totp_pending_secret TEXT;
        ALTER TABLE users ADD COLUMN recovery_codes_json TEXT DEFAULT '[]';
    """),
    (5, """
        ALTER TABLE users ADD COLUMN totp_last_counter INTEGER;
    """),
    # Sesiones revocables, tokens de API y eventos de auditoría (cyberhound/core/accounts_db.py)
    (6, SQLITE_ACCOUNTS),
    # Análisis programados (core/schedules.py) y fixes remotos que se pueden deshacer (core/remote_fixes.py)
    (7, SCHEDULES_TABLE + REMOTE_FIXES_TABLE),
    # Credenciales SSH guardadas (core/ssh_credentials.py) y su uso en los análisis programados
    (8, SSH_CREDENTIALS_TABLE + "ALTER TABLE schedules ADD COLUMN ssh_credential TEXT;"),
    # Claves de host SSH conocidas (core/ssh_host_keys.py)
    (9, SSH_HOST_KEYS_TABLE),
]
DEFAULT_DB_PATH = DATA_DIR / "cyberhound.db"

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type      TEXT NOT NULL,
    target         TEXT NOT NULL DEFAULT 'localhost',
    started_at     TEXT NOT NULL,
    finished_at    TEXT,
    duration_s     REAL,
    score          INTEGER,
    total_findings INTEGER DEFAULT 0,
    critical       INTEGER DEFAULT 0,
    high           INTEGER DEFAULT 0,
    medium         INTEGER DEFAULT 0,
    low            INTEGER DEFAULT 0,
    status         TEXT DEFAULT 'running',
    triggered_by   TEXT DEFAULT 'manual'
);
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id),
    finding_id  TEXT NOT NULL,
    category    TEXT NOT NULL,
    severity    TEXT NOT NULL,
    title       TEXT NOT NULL,
    description TEXT,
    remediation TEXT,
    evidence    TEXT,
    auto_fix    INTEGER DEFAULT 0,
    file_path   TEXT,
    line_number INTEGER DEFAULT 0,
    source_host TEXT DEFAULT '',
    fixed_at    TEXT,
    fixed_by    TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    ip            TEXT PRIMARY KEY,
    mac           TEXT DEFAULT '',
    hostname      TEXT DEFAULT '',
    vendor        TEXT DEFAULT '',
    os_name       TEXT DEFAULT '',
    open_ports    TEXT DEFAULT '[]',
    risk_level    TEXT DEFAULT 'unknown',
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    is_authorized INTEGER DEFAULT 1,
    notes         TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS suppressions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id_pattern  TEXT NOT NULL UNIQUE,
    reason              TEXT NOT NULL,
    created_by          TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    expires_at          TEXT
);
CREATE TABLE IF NOT EXISTS users (
    username           TEXT PRIMARY KEY,
    password_hash      TEXT NOT NULL,
    role               TEXT NOT NULL DEFAULT 'viewer',
    created_at         TEXT NOT NULL,
    last_login         TEXT,
    active             INTEGER DEFAULT 1,
    totp_enabled       INTEGER DEFAULT 0,
    totp_secret        TEXT,
    totp_pending_secret TEXT,
    recovery_codes_json TEXT DEFAULT '[]',
    totp_last_counter  INTEGER
);
CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER REFERENCES scans(id),
    level      TEXT NOT NULL,
    message    TEXT NOT NULL,
    sent       INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    sent_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id  ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_scans_started_at  ON scans(started_at);
CREATE INDEX IF NOT EXISTS idx_scans_type        ON scans(scan_type);
"""
SCHEMA += SQLITE_ACCOUNTS + SCHEDULES_TABLE + REMOTE_FIXES_TABLE + SSH_CREDENTIALS_TABLE + SSH_HOST_KEYS_TABLE



@dataclass
class AssetRecord:
    ip:           str
    mac:          str = ""
    hostname:     str = ""
    vendor:       str = ""
    os_name:      str = ""
    open_ports:   str = "[]"
    risk_level:   str = "unknown"
    first_seen:   str = field(default_factory=lambda: _now())
    last_seen:    str = field(default_factory=lambda: _now())
    is_authorized: int = 1
    notes:        str = ""


@dataclass
class UserRecord:
    username:      str
    password_hash: str
    role:          str = "viewer"
    created_at:    str = field(default_factory=lambda: _now())
    last_login:    str | None = None
    active:        int = 1


def _now() -> str:
    return datetime.now(UTC).isoformat()


class Database(AccountsMixin, SchedulesMixin, RemoteFixesMixin, SSHCredentialsMixin, SSHHostKeysMixin):
    def __init__(self, path: Path = DEFAULT_DB_PATH) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    # ── SQL genérico (lo usa AccountsMixin) ───────────────────────────────────

    async def _run(self, sql: str, *args) -> int:
        async with aiosqlite.connect(str(self.path)) as db:
            cur = await db.execute(sql, args)
            await db.commit()
            return cur.rowcount

    async def _rows(self, sql: str, *args) -> list[dict]:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(sql, args) as cur:
                return [dict(r) for r in await cur.fetchall()]

    async def _val(self, sql: str, *args):
        async with aiosqlite.connect(str(self.path)) as db, db.execute(sql, args) as cur:
            row = await cur.fetchone()
            return row[0] if row else None

    async def init(self) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.executescript(SCHEMA)
            async with db.execute("SELECT MAX(version) FROM schema_version") as cur:
                row = await cur.fetchone()
                current = row[0] if row and row[0] else 0

            # Aplicar migraciones pendientes
            for version, migration_sql in MIGRATIONS:
                if current < version:
                    # Cada ALTER TABLE por separado para que un fallo no aborte todo
                    for stmt in migration_sql.strip().split(";"):
                        stmt = stmt.strip()
                        if not stmt:
                            continue
                        try:
                            await db.execute(stmt)
                            logger.debug("Migración v%d aplicada: %s", version, stmt[:60])
                        except Exception as e:
                            # La columna ya existe — OK (puede pasar si la BD fue
                            # creada con el esquema nuevo pero la versión es antigua)
                            if "duplicate column" in str(e).lower() or \
                               "already exists" in str(e).lower():
                                logger.debug("Columna ya existe (OK): %s", stmt[:60])
                            else:
                                logger.warning("Migración v%d: %s — %s", version, stmt[:60], e)
                    await db.execute(
                        "INSERT OR REPLACE INTO schema_version VALUES (?,?)",
                        (version, _now()),
                    )
                    current = version

            await db.commit()
        self.path.chmod(0o600)
        logger.info("Base de datos inicializada (v%d): %s", current, self.path)

    # ── Scans ─────────────────────────────────────────────────────────────────

    async def create_scan(
        self, scan_type: str, target: str = "localhost",
        triggered_by: str = "manual",
    ) -> int:
        async with aiosqlite.connect(str(self.path)) as db:
            async with db.execute(
                "INSERT INTO scans (scan_type,target,started_at,status,triggered_by)"
                " VALUES (?,?,?,'running',?)",
                (scan_type, target, _now(), triggered_by),
            ) as cur:
                scan_id = cur.lastrowid
            await db.commit()
        if scan_id is None:
            raise RuntimeError("No se pudo obtener el ID del scan insertado")
        return scan_id

    async def complete_scan(
        self, scan_id: int, findings: list[Finding], score: int | None = None
    ) -> None:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            if f.severity in counts:
                counts[f.severity] += 1

        if score is None:
            try:
                from cyberhound.core.scoring import compute_score
                result = compute_score(findings)
                score = result.score
                logger.debug(
                    "Scoring avanzado: %d (%s) | exposición=%.1fx",
                    score, result.grade, result.context.exposure_multiplier,
                )
            except Exception as e:
                logger.warning("Scoring avanzado falló, usando básico: %s", e)
                score = max(0, 100
                            - counts["critical"] * 20
                            - counts["high"] * 10
                            - counts["medium"] * 4
                            - counts["low"])
        now = _now()
        async with aiosqlite.connect(str(self.path)) as db:
            async with db.execute(
                "SELECT started_at FROM scans WHERE id=?", (scan_id,)
            ) as cur:
                row = await cur.fetchone()
            try:
                duration = time.time() - datetime.fromisoformat(row[0]).timestamp()
            except Exception:
                duration = 0.0
            await db.execute(
                """UPDATE scans SET finished_at=?,duration_s=?,score=?,
                   total_findings=?,critical=?,high=?,medium=?,low=?,
                   status='completed' WHERE id=?""",
                (now, duration, score, len(findings),
                 counts["critical"], counts["high"], counts["medium"], counts["low"],
                 scan_id),
            )
            await db.executemany(
                """INSERT INTO findings
                   (scan_id,finding_id,category,severity,title,description,
                    remediation,evidence,auto_fix,file_path,line_number,source_host)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                [(scan_id, f.id, f.category, f.severity, f.title,
                  f.description, f.remediation, f.evidence,
                  int(f.auto_fix), f.file_path, f.line_number, f.source_host)
                 for f in findings],
            )
            await db.commit()
        logger.info("Scan %d completado: %d hallazgos, score=%d", scan_id, len(findings), score)

    async def fail_scan(self, scan_id: int) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE scans SET status='failed',finished_at=? WHERE id=?",
                (_now(), scan_id),
            )
            await db.commit()

    async def get_scan_history(
        self, scan_type: str | None = None, limit: int = 50
    ) -> list[dict]:
        q = "SELECT * FROM scans"
        p: list = []
        if scan_type:
            q += " WHERE scan_type=?"
            p.append(scan_type)
        q += " ORDER BY started_at DESC LIMIT ?"
        p.append(limit)
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(q, p) as cur:
                return [dict(r) for r in await cur.fetchall()]

    async def get_scan(self, scan_id: int) -> dict | None:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)) as cur:
                row = await cur.fetchone()
                return dict(row) if row else None

    async def get_scan_findings(self, scan_id: int) -> list[dict]:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                """SELECT * FROM findings WHERE scan_id=?
                   ORDER BY CASE severity
                     WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                     WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END""",
                (scan_id,),
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]

    async def is_malware_file(self, file_path: str) -> bool:
        """¿Lo señaló un análisis de malware hecho en este servidor? No valen las auditorías importadas ni los
        informes de agentes: su contenido lo elige quien los envía."""
        async with aiosqlite.connect(str(self.path)) as db:
            async with db.execute(
                "SELECT 1 FROM findings f JOIN scans s ON s.id=f.scan_id WHERE f.file_path=? "
                "AND f.category LIKE 'malware/%' AND s.scan_type='malware' "
                "AND s.triggered_by IN ('manual','scheduler') LIMIT 1",
                (file_path,),
            ) as cur:
                return await cur.fetchone() is not None

    async def get_score_trend(self, scan_type: str = "audit", days: int = 30) -> list[dict]:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                """SELECT started_at,score,total_findings,critical,high
                   FROM scans WHERE scan_type=? AND status='completed'
                     AND started_at >= datetime('now',? || ' days')
                   ORDER BY started_at ASC""",
                (scan_type, f"-{days}"),
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]

    async def get_comparison(self, scan_id: int) -> dict:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT scan_type FROM scans WHERE id=?", (scan_id,)
            ) as cur:
                row = await cur.fetchone()
                if not row:
                    return {}
                scan_type = row["scan_type"]
            async with db.execute(
                """SELECT id FROM scans WHERE scan_type=? AND status='completed'
                   AND id<? ORDER BY id DESC LIMIT 1""",
                (scan_type, scan_id),
            ) as cur:
                prev_row = await cur.fetchone()
                if not prev_row:
                    return {"first_scan": True}
                prev_id = prev_row["id"]
            async with db.execute(
                "SELECT finding_id,severity FROM findings WHERE scan_id=?", (scan_id,)
            ) as cur:
                current = {r["finding_id"]: r["severity"] for r in await cur.fetchall()}
            async with db.execute(
                "SELECT finding_id,severity FROM findings WHERE scan_id=?", (prev_id,)
            ) as cur:
                previous = {r["finding_id"]: r["severity"] for r in await cur.fetchall()}
        new_ids  = set(current) - set(previous)
        resolved = set(previous) - set(current)
        return {
            "previous_scan_id": prev_id,
            "new":      [{"id": i, "severity": current[i]}  for i in new_ids],
            "resolved": [{"id": i, "severity": previous[i]} for i in resolved],
            "unchanged": len(set(current) & set(previous)),
        }

    async def mark_finding_fixed(self, scan_id: int, finding_id: str, fixed_by: str) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE findings SET fixed_at=?,fixed_by=? WHERE scan_id=? AND finding_id=?",
                (_now(), fixed_by, scan_id, finding_id),
            )
            await db.commit()

    # ── Assets ────────────────────────────────────────────────────────────────

    async def upsert_asset(self, asset: AssetRecord) -> bool:
        now = _now()
        async with aiosqlite.connect(str(self.path)) as db:
            async with db.execute(
                "SELECT ip FROM assets WHERE ip=?", (asset.ip,)
            ) as cur:
                is_new = (await cur.fetchone()) is None
            if is_new:
                await db.execute(
                    """INSERT INTO assets
                       (ip,mac,hostname,vendor,os_name,open_ports,
                        risk_level,first_seen,last_seen,is_authorized)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (asset.ip, asset.mac, asset.hostname, asset.vendor,
                     asset.os_name, asset.open_ports, asset.risk_level,
                     now, now, asset.is_authorized),
                )
            else:
                await db.execute(
                    """UPDATE assets SET mac=?,hostname=?,vendor=?,os_name=?,
                       open_ports=?,risk_level=?,last_seen=? WHERE ip=?""",
                    (asset.mac, asset.hostname, asset.vendor, asset.os_name,
                     asset.open_ports, asset.risk_level, now, asset.ip),
                )
            await db.commit()
        return is_new

    async def get_assets(self) -> list[dict]:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM assets ORDER BY last_seen DESC"
            ) as cur:
                rows = await cur.fetchall()
                result = []
                for r in rows:
                    d = dict(r)
                    try:
                        d["open_ports"] = json.loads(d.get("open_ports", "[]"))
                    except Exception:
                        d["open_ports"] = []
                    result.append(d)
                return result

    async def get_new_assets_since(self, hours: int = 24) -> list[dict]:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM assets WHERE first_seen >= datetime('now',? || ' hours')",
                (f"-{hours}",),
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]

    async def set_asset_authorized(self, ip: str, authorized: bool, notes: str = "") -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE assets SET is_authorized=?,notes=? WHERE ip=?",
                (int(authorized), notes, ip),
            )
            await db.commit()

    # ── Suppressions ──────────────────────────────────────────────────────────

    async def add_suppression(
        self, pattern: str, reason: str, created_by: str,
        expires_at: str | None = None,
    ) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                """INSERT OR REPLACE INTO suppressions
                   (finding_id_pattern,reason,created_by,created_at,expires_at)
                   VALUES (?,?,?,?,?)""",
                (pattern, reason, created_by, _now(), expires_at),
            )
            await db.commit()

    async def remove_suppression(self, pattern: str) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "DELETE FROM suppressions WHERE finding_id_pattern=?", (pattern,)
            )
            await db.commit()

    async def get_suppressions(self) -> list[dict]:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM suppressions ORDER BY created_at DESC"
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]

    async def is_suppressed(self, finding_id: str) -> bool:
        now = _now()
        for s in await self.get_suppressions():
            if s.get("expires_at") and s["expires_at"] < now:
                continue
            if fnmatch.fnmatch(finding_id, s["finding_id_pattern"]):
                return True
        return False

    async def filter_suppressed(self, findings: list[Finding]) -> list[Finding]:
        result = []
        for f in findings:
            if not await self.is_suppressed(f.id):
                result.append(f)
        suppressed = len(findings) - len(result)
        if suppressed:
            logger.info("Suprimidos %d findings (falsos positivos)", suppressed)
        return result

    # ── Users ─────────────────────────────────────────────────────────────────

    async def ensure_admin_exists(self, username: str, password_hash: str) -> None:
        if not await self.get_user(username):
            await self.create_user(UserRecord(
                username=username, password_hash=password_hash, role="admin"
            ))
            logger.info("Usuario admin '%s' creado", username)

    async def create_user(self, user: UserRecord) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "INSERT INTO users (username,password_hash,role,created_at,active)"
                " VALUES (?,?,?,?,?)",
                (user.username, user.password_hash, user.role, user.created_at, user.active),
            )
            await db.commit()

    async def get_user(self, username: str) -> dict | None:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM users WHERE username=? AND active=1", (username,)
            ) as cur:
                row = await cur.fetchone()
                return dict(row) if row else None

    async def update_last_login(self, username: str) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE users SET last_login=? WHERE username=?", (_now(), username)
            )
            await db.commit()

    async def update_user(self, username: str, **kwargs) -> None:
        allowed = {"password_hash", "role", "active", "totp_secret"}
        fields = {k: v for k, v in kwargs.items() if k in allowed}
        if not fields:
            return
        sets = ", ".join(f"{k}=?" for k in fields)
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                f"UPDATE users SET {sets} WHERE username=?",  # nosec B608 - columnas filtradas por la lista blanca 'allowed'
                [*fields.values(), username],
            )
            await db.commit()

    async def list_users(self) -> list[dict]:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT username,role,created_at,last_login,active FROM users"
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]

    # ── Notifications ─────────────────────────────────────────────────────────

    async def add_notification(
        self, message: str, level: str = "info", scan_id: int | None = None
    ) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "INSERT INTO notifications (scan_id,level,message,created_at) VALUES (?,?,?,?)",
                (scan_id, level, message, _now()),
            )
            await db.commit()

    async def get_pending_notifications(self) -> list[dict]:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM notifications WHERE sent=0 ORDER BY created_at ASC"
            ) as cur:
                return [dict(r) for r in await cur.fetchall()]

    async def mark_notification_sent(self, notif_id: int) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE notifications SET sent=1,sent_at=? WHERE id=?", (_now(), notif_id)
            )
            await db.commit()

    # ── Dashboard stats ───────────────────────────────────────────────────────

    async def get_dashboard_stats(self) -> dict:
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            last_scans = {}
            for stype in ("audit", "malware", "network", "code"):
                async with db.execute(
                    "SELECT * FROM scans WHERE scan_type=? AND status='completed'"
                    " ORDER BY started_at DESC LIMIT 1",
                    (stype,),
                ) as cur:
                    row = await cur.fetchone()
                    last_scans[stype] = dict(row) if row else None

            async with db.execute("SELECT COUNT(*) as n FROM assets") as cur:
                row = await cur.fetchone()
                total_assets = row["n"] if row else 0

            async with db.execute(
                "SELECT COUNT(*) as n FROM assets WHERE is_authorized=0"
            ) as cur:
                row = await cur.fetchone()
                unauthorized = row["n"] if row else 0

            async with db.execute(
                """SELECT date(started_at) as day, AVG(score) as avg_score
                   FROM scans WHERE scan_type='audit' AND status='completed'
                     AND started_at >= datetime('now','-30 days')
                   GROUP BY day ORDER BY day ASC"""
            ) as cur:
                score_trend = [dict(r) for r in await cur.fetchall()]

            critical_findings: list[dict] = []
            if last_scans.get("audit"):
                async with db.execute(
                    "SELECT * FROM findings WHERE scan_id=? AND severity='critical'"
                    " AND fixed_at IS NULL LIMIT 10",
                    (last_scans["audit"]["id"],),
                ) as cur:
                    critical_findings = [dict(r) for r in await cur.fetchall()]

        return {
            "last_scans":          last_scans,
            "total_assets":        total_assets,
            "unauthorized_assets": unauthorized,
            "score_trend":         score_trend,
            "critical_findings":   critical_findings,
        }

    # ── TOTP / 2FA ────────────────────────────────────────────────────────────

    async def set_totp_pending(
        self, username: str, secret: str, recovery_codes: list[str]
    ) -> None:
        """Guarda el secreto TOTP pendiente de verificación (2FA no activo aún)."""
        import json as _json

        from cyberhound.core.totp import hash_recovery_code
        hashes = [hash_recovery_code(c) for c in recovery_codes]
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE users SET totp_pending_secret=?, recovery_codes_json=? WHERE username=?",
                (secret, _json.dumps(hashes), username),
            )
            await db.commit()

    async def get_totp_pending(self, username: str) -> dict | None:
        """Devuelve el secreto TOTP pendiente para verificar la activación."""
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT totp_pending_secret FROM users WHERE username=?", (username,)
            ) as cur:
                row = await cur.fetchone()
                if row and row["totp_pending_secret"]:
                    return {"secret": row["totp_pending_secret"]}
        return None

    async def activate_totp(self, username: str) -> None:
        """Activa el 2FA moviendo el secreto pendiente al activo."""
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE users SET totp_enabled=1, totp_secret=totp_pending_secret, "
                "totp_pending_secret=NULL WHERE username=?",
                (username,),
            )
            await db.commit()

    async def disable_totp(self, username: str) -> None:
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE users SET totp_enabled=0, totp_secret=NULL, "
                "totp_pending_secret=NULL WHERE username=?",
                (username,),
            )
            await db.commit()

    async def update_totp_last_counter(self, username: str, counter: int) -> None:
        """Registra el último paso (step) TOTP consumido -- impide reutilizar
        el mismo código dos veces. Ver bug real corregido 2026-08-09 en
        `TOTPManager.verify`/`activate_2fa`."""
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE users SET totp_last_counter=? WHERE username=?",
                (counter, username),
            )
            await db.commit()

    async def update_recovery_codes(self, username: str, hashes: list[str]) -> None:
        import json as _json
        async with aiosqlite.connect(str(self.path)) as db:
            await db.execute(
                "UPDATE users SET recovery_codes_json=? WHERE username=?",
                (_json.dumps(hashes), username),
            )
            await db.commit()

