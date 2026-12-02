# Política de seguridad

## Versiones soportadas

Solo se corrigen fallos en la **última versión publicada** (la más reciente de
[Releases](https://github.com/jl-segurayuste/cyberhound-pro/releases)) y en la
rama `master`. La imagen Docker correspondiente es la de la misma etiqueta.

## Cómo avisar de una vulnerabilidad

**No abras un issue público.** Usa el aviso privado de GitHub:
pestaña *Security* → [*Report a vulnerability*](https://github.com/jl-segurayuste/cyberhound-pro/security/advisories/new).

Incluye, si puedes:

- qué ocurre y qué impacto tiene (por ejemplo, si permite saltarse la
  autenticación o acceder a datos de otra organización),
- cómo reproducirlo, con datos ficticios,
- la versión y cómo está desplegado (Docker o instalación directa).

Responderé en un plazo de 7 días. Si se confirma, se publicará una versión
corregida y un aviso de seguridad mencionando a quien lo comunicó, salvo que
prefiera no aparecer.

## Antes de avisar

CyberHound Pro ejecuta auditorías y correcciones con privilegios sobre los
equipos que gestiona: es esperado que pueda cambiar su configuración. Lo que
interesa son los casos en los que **alguien sin permiso** consigue hacerlo, o
en los que una corrección deja el equipo en peor estado que antes.
