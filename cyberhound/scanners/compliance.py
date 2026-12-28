"""
Compliance automático para CyberHound Pro.

Mapea los hallazgos detectados a controles de los principales marcos normativos:
  - ENS (Esquema Nacional de Seguridad) — España, obligatorio para AAPP
  - ISO 27001:2022 — estándar internacional de SGSI
  - PCI-DSS v4.0 — sector de pagos
  - CIS Controls v8 — Centro de Seguridad de Internet

Cada finding de CyberHound tiene un ID y categoría que se mapea a los
controles correspondientes. El resultado es un informe de cumplimiento
que muestra qué controles están cubiertos, cuáles no, y el nivel de
cumplimiento global por marco.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from cyberhound.core.models import Finding

# ── Mapeo finding_category → controles ───────────────────────────────────────

@dataclass
class Control:
    id:          str
    title:       str
    framework:   str     # ens | iso27001 | pci-dss | cis
    section:     str
    priority:    str = "medium"   # low | medium | high | critical


# ── Nombres oficiales de las medidas y controles usados ──────────────────────

# RD 311/2022, anexo II: https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191
ENS_MEASURES: dict[str, str] = {
    "op.acc.1": "Identificación",
    "op.acc.2": "Requisitos de acceso",
    "op.acc.4": "Proceso de gestión de derechos de acceso",
    "op.acc.6": "Mecanismo de autenticación (usuarios de la organización)",
    "op.exp.2": "Configuración de seguridad",
    "op.exp.3": "Gestión de la configuración de seguridad",
    "op.exp.4": "Mantenimiento y actualizaciones de seguridad",
    "op.exp.6": "Protección frente a código dañino",
    "op.exp.8": "Registro de la actividad",
    "op.mon.1": "Detección de intrusión",
    "mp.com.1": "Perímetro seguro",
    "mp.s.2":   "Protección de servicios y aplicaciones web",
}

ENS_SECTIONS: dict[str, str] = {
    "op.acc": "Marco operacional — Control de acceso",
    "op.exp": "Marco operacional — Explotación",
    "op.mon": "Marco operacional — Monitorización del sistema",
    "mp.com": "Medidas de protección — Protección de las comunicaciones",
    "mp.s":   "Medidas de protección — Protección de los servicios",
}

# Anexo A de ISO/IEC 27001:2022 (numeración 5-8, no la A.9-A.18 de 2013)
ISO_CONTROLS: dict[str, str] = {
    "5.16": "Gestión de identidades",
    "5.17": "Información de autenticación",
    "8.2":  "Derechos de acceso privilegiado",
    "8.3":  "Restricción del acceso a la información",
    "8.5":  "Autenticación segura",
    "8.7":  "Protección contra el malware",
    "8.8":  "Gestión de vulnerabilidades técnicas",
    "8.9":  "Gestión de la configuración",
    "8.15": "Registro de eventos",
    "8.16": "Actividades de supervisión",
    "8.20": "Seguridad de las redes",
    "8.21": "Seguridad de los servicios de red",
    "8.22": "Segregación de redes",
    "8.26": "Requisitos de seguridad de las aplicaciones",
}

ISO_SECTIONS: dict[str, str] = {
    "5": "A.5 Controles organizativos",
    "8": "A.8 Controles tecnológicos",
}


def _ens(code: str, priority: str) -> Control:
    """Medida del ENS con su nombre oficial; un código que no esté en el catálogo es un error."""
    return Control(f"ENS-{code.upper()}", ENS_MEASURES[code], "ens",
                   ENS_SECTIONS[code.rsplit(".", 1)[0]], priority)


def _iso(code: str, priority: str) -> Control:
    """Control del anexo A de ISO/IEC 27001:2022."""
    return Control(f"ISO-A.{code}", ISO_CONTROLS[code], "iso27001",
                   ISO_SECTIONS[code.split(".")[0]], priority)


# Mapeo: categoría del finding → lista de controles que aborda
CATEGORY_TO_CONTROLS: dict[str, list[Control]] = {

    # ── SSH ──────────────────────────────────────────────────────────────────
    "ssh": [
        _ens("op.acc.6", "high"),
        _iso("8.5", "high"),
        Control("PCI-8.6",       "Gestión de autenticación",         "pci-dss",  "Requerimiento 8", "high"),
        Control("CIS-4.1",       "Configuración segura de software",  "cis",      "Control 4", "high"),
    ],
    "ssh/cve": [
        _ens("op.exp.4", "critical"),
        _iso("8.8", "critical"),
        Control("PCI-6.3.3",     "Actualización de parches de seguridad", "pci-dss", "Requerimiento 6", "critical"),
        Control("CIS-7.1",       "Gestión continua de vulnerabilidades", "cis",    "Control 7", "critical"),
    ],

    # ── Firewall / Red ────────────────────────────────────────────────────────
    "firewall": [
        _ens("mp.com.1", "high"),
        _iso("8.20", "high"),
        Control("PCI-1.2",       "Configuración del firewall",        "pci-dss",  "Requerimiento 1", "high"),
        Control("CIS-12.1",      "Infraestructura de red segura",    "cis",       "Control 12", "high"),
    ],
    "network": [
        _ens("mp.com.1", "high"),
        _iso("8.21", "medium"),
        Control("CIS-12.2",      "Monitoreo de la red",              "cis",      "Control 12", "medium"),
    ],

    # ── Autenticación ─────────────────────────────────────────────────────────
    "authentication": [
        _ens("op.acc.6", "critical"),
        _iso("8.5", "high"),
        Control("PCI-8.2",       "Identificación única de usuarios",  "pci-dss",  "Requerimiento 8", "critical"),
        Control("CIS-5.1",       "Gestión de cuentas",               "cis",      "Control 5", "high"),
    ],
    "passwords": [
        _ens("op.acc.6", "high"),
        _iso("5.17", "high"),
        Control("PCI-8.3",       "Seguridad de contraseñas",         "pci-dss",  "Requerimiento 8", "high"),
        Control("CIS-5.2",       "Gestión de privilegios",           "cis",      "Control 5", "high"),
    ],

    # ── Kernel / Sistema ──────────────────────────────────────────────────────
    "kernel": [
        _ens("op.exp.2", "high"),
        _iso("8.9", "medium"),
        Control("CIS-4.1",       "Configuración segura de SO",       "cis",      "Control 4", "high"),
    ],
    "integrity": [
        _ens("op.exp.3", "high"),
        _iso("8.7", "high"),
        Control("PCI-11.3",      "Detección de cambios no autorizados", "pci-dss", "Requerimiento 11", "high"),
        Control("CIS-10.1",      "Defensa contra malware",           "cis",      "Control 10", "high"),
    ],

    # ── Auditoría y logs ──────────────────────────────────────────────────────
    "audit": [
        _ens("op.exp.8", "high"),
        _iso("8.15", "high"),
        Control("PCI-10.2",      "Registro de auditoría",            "pci-dss",  "Requerimiento 10", "high"),
        Control("CIS-8.1",       "Auditoría de logs",                "cis",      "Control 8", "high"),
    ],
    "logging": [
        _ens("op.exp.8", "medium"),
        _iso("8.15", "medium"),
        Control("PCI-10.3",      "Protección de logs de auditoría",  "pci-dss",  "Requerimiento 10", "medium"),
    ],

    # ── Filesystem / Permisos ────────────────────────────────────────────────
    "filesystem": [
        _ens("op.acc.2", "medium"),
        _iso("8.3", "medium"),
        Control("CIS-3.1",       "Protección de datos",              "cis",      "Control 3", "medium"),
    ],

    # ── Actualizaciones ───────────────────────────────────────────────────────
    "updates": [
        _ens("op.exp.4", "high"),
        _iso("8.8", "high"),
        Control("PCI-6.3.3",     "Actualizaciones de seguridad",     "pci-dss",  "Requerimiento 6", "high"),
        Control("CIS-7.4",       "Gestión de parches",               "cis",      "Control 7", "high"),
    ],

    # ── Docker / Kubernetes ──────────────────────────────────────────────────
    "docker/privilege": [
        _ens("op.exp.2", "high"),
        _iso("8.9", "high"),
        Control("CIS-16.6",      "Gestión de contenedores",          "cis",      "Control 16", "high"),
    ],
    "kubernetes/rbac": [
        _ens("op.acc.4", "high"),
        _iso("8.2", "critical"),
        Control("CIS-5.4",       "Gestión de cuentas de servicio",   "cis",      "Control 5", "high"),
    ],

    # ── Cumplimiento ─────────────────────────────────────────────────────────
    "compliance": [
        _ens("op.acc.6", "medium"),
        _iso("8.5", "medium"),
    ],

    # ── Bastionado con perfiles SCAP (scanners/scap_baseline.py) ─────────────
    "ccn-stic": [
        _ens("op.exp.2", "high"),
        _iso("8.9", "medium"),
        Control("CIS-4.1",       "Configuración segura de SO",       "cis",      "Control 4", "high"),
    ],
    "disa-stig": [
        _ens("op.exp.2", "high"),
        Control("PCI-2.2",       "Normas de configuración del sistema", "pci-dss", "Requerimiento 2", "high"),
        Control("CIS-4.1",       "Configuración segura de SO",       "cis",      "Control 4", "high"),
    ],

    # ── LDAP / AD ────────────────────────────────────────────────────────────
    "ldap/accounts": [
        _ens("op.acc.1", "high"),
        _iso("5.16", "high"),
        Control("CIS-5.1",       "Inventario de cuentas",            "cis",      "Control 5", "high"),
    ],
    "ldap/policy": [
        _ens("op.acc.6", "high"),
        _iso("5.17", "high"),
        Control("PCI-8.3.6",     "Longitud mínima de contraseña",    "pci-dss",  "Requerimiento 8", "high"),
    ],

    # ── Malware ──────────────────────────────────────────────────────────────
    "malware/yara": [
        _ens("op.exp.6", "critical"),
        _iso("8.7", "critical"),
        Control("PCI-5.2",       "Protección de sistemas contra malware", "pci-dss", "Requerimiento 5", "critical"),
        Control("CIS-10.2",      "Anti-malware",                     "cis",      "Control 10", "critical"),
    ],
    "malware/webshell": [
        _ens("op.exp.6", "critical"),
        _ens("mp.s.2", "critical"),
        _iso("8.7", "critical"),
        Control("PCI-6.4",       "Seguridad de aplicaciones web",    "pci-dss",  "Requerimiento 6", "critical"),
    ],

    # ── Monitor en tiempo real ────────────────────────────────────────────────
    "monitor/exec": [
        _ens("op.mon.1", "critical"),
        _iso("8.16", "critical"),
        Control("CIS-8.11",      "Conducta de alertas",              "cis",      "Control 8", "critical"),
    ],
    "monitor/integrity": [
        _ens("op.exp.3", "high"),
        _iso("8.16", "high"),
        Control("PCI-10.4",      "Sincronización de tiempo",         "pci-dss",  "Requerimiento 10", "high"),
    ],

    # ── Servicios ─────────────────────────────────────────────────────────────
    "services/nginx": [
        _ens("mp.s.2", "high"),
        _iso("8.26", "high"),
        Control("PCI-6.2",       "Protección de aplicaciones orientadas al público", "pci-dss", "Requerimiento 6", "high"),
    ],
    "services/mysql": [
        _ens("op.exp.2", "high"),
        _iso("8.22", "high"),
        Control("PCI-3.4",       "Protección de datos almacenados",  "pci-dss",  "Requerimiento 3", "critical"),
    ],
}


# ── Generador de informe de compliance ───────────────────────────────────────

@dataclass
class ComplianceResult:
    framework:     str
    total_controls: int
    covered:        int
    failed:         int
    not_applicable: int
    score_pct:      float
    failed_controls: list[dict] = field(default_factory=list)
    covered_controls: list[dict] = field(default_factory=list)

    @property
    def status(self) -> str:
        if self.score_pct >= 90:
            return "CONFORME"
        elif self.score_pct >= 70:
            return "PARCIALMENTE_CONFORME"
        else:
            return "NO_CONFORME"


def analyze_compliance(
    findings: list[Finding],
    frameworks: list[str] | None = None,
) -> dict[str, ComplianceResult]:
    """
    Analiza el cumplimiento normativo a partir de los hallazgos.

    Args:
        findings: Lista de hallazgos de CyberHound
        frameworks: Marcos a analizar (None = todos)

    Returns:
        Dict framework → ComplianceResult
    """
    target_frameworks = set(frameworks or ["ens", "iso27001", "pci-dss", "cis"])

    # Recopilar todos los controles definidos
    all_controls: dict[str, Control] = {}
    for controls in CATEGORY_TO_CONTROLS.values():
        for ctrl in controls:
            if ctrl.framework in target_frameworks:
                all_controls[ctrl.id] = ctrl

    # Identificar qué controles están fallando (tienen un finding asociado)
    failed_control_ids: dict[str, list[str]] = {}  # ctrl_id → finding_titles
    for finding in findings:
        if finding.passed:   # p. ej. el resumen de cumplimiento de un perfil SCAP
            continue
        category = finding.category or ""
        # Buscar también por prefijo de categoría
        matched_controls = CATEGORY_TO_CONTROLS.get(category, [])
        if not matched_controls:
            for cat, controls in CATEGORY_TO_CONTROLS.items():
                if category.startswith(cat) or cat.startswith(category.split("/")[0]):
                    matched_controls = controls
                    break

        for ctrl in matched_controls:
            if ctrl.framework in target_frameworks:
                if ctrl.id not in failed_control_ids:
                    failed_control_ids[ctrl.id] = []
                failed_control_ids[ctrl.id].append(finding.title or finding.id)

    # Construir resultado por framework
    results: dict[str, ComplianceResult] = {}
    for fw in target_frameworks:
        fw_controls = {cid: ctrl for cid, ctrl in all_controls.items() if ctrl.framework == fw}
        total = len(fw_controls)
        if total == 0:
            continue

        failed_list = []
        covered_list = []

        for cid, ctrl in fw_controls.items():
            if cid in failed_control_ids:
                failed_list.append({
                    "id":       cid,
                    "title":    ctrl.title,
                    "section":  ctrl.section,
                    "priority": ctrl.priority,
                    "findings": failed_control_ids[cid][:3],  # max 3 findings por control
                })
            else:
                covered_list.append({
                    "id":      cid,
                    "title":   ctrl.title,
                    "section": ctrl.section,
                })

        failed_count   = len(failed_list)
        covered_count  = total - failed_count
        score_pct      = round((covered_count / total) * 100, 1) if total > 0 else 100.0

        results[fw] = ComplianceResult(
            framework=fw,
            total_controls=total,
            covered=covered_count,
            failed=failed_count,
            not_applicable=0,
            score_pct=score_pct,
            failed_controls=sorted(
                failed_list,
                key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["priority"], 4)
            ),
            covered_controls=covered_list,
        )

    return results


@dataclass
class ComplianceDrop:
    """Un marco normativo cuyo score bajó entre dos scans (compliance en
    tiempo real — alerta cuando un hallazgo nuevo tumba un control que antes
    pasaba)."""
    framework:       str
    previous_score:  float
    current_score:   float

    @property
    def delta(self) -> float:
        return round(self.previous_score - self.current_score, 1)


def detect_compliance_drops(
    previous_findings: list[Finding],
    current_findings: list[Finding],
    frameworks: list[str] | None = None,
) -> list[ComplianceDrop]:
    """Compara el cumplimiento normativo de dos scans (normalmente el de hoy
    contra el anterior del mismo tipo) y devuelve un `ComplianceDrop` por cada
    framework cuyo `score_pct` bajó. Un marco que no bajó (igual o mejoró) no
    aparece. Determinista y sin efectos secundarios — pensado para llamarse
    desde el scheduler tras cada auditoría."""
    previous = analyze_compliance(previous_findings, frameworks)
    current = analyze_compliance(current_findings, frameworks)
    drops = []
    for fw, curr in current.items():
        prev = previous.get(fw)
        if prev and curr.score_pct < prev.score_pct:
            drops.append(ComplianceDrop(framework=fw, previous_score=prev.score_pct, current_score=curr.score_pct))
    return drops


def compliance_to_dict(results: dict[str, ComplianceResult]) -> dict:
    """Serializa los resultados de compliance a dict para la API."""
    return {
        fw: {
            "framework":        res.framework,
            "status":           res.status,
            "score_pct":        res.score_pct,
            "total_controls":   res.total_controls,
            "covered":          res.covered,
            "failed":           res.failed,
            "failed_controls":  res.failed_controls,
            "covered_controls": res.covered_controls[:20],  # max 20 en la API
        }
        for fw, res in results.items()
    }


FRAMEWORK_NAMES = {
    "ens":      "ENS — Esquema Nacional de Seguridad",
    "iso27001": "ISO 27001:2022",
    "pci-dss":  "PCI-DSS v4.0",
    "cis":      "CIS Controls v8",
}
