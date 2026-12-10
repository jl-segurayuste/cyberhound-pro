# Contribuir

Gracias por el interés. Las incidencias y propuestas se abren como issue; los fallos de
seguridad, **nunca** como issue público: ver [SECURITY.md](SECURITY.md).

Al contribuir aceptas que tu aportación se publique con la licencia del proyecto,
[AGPL-3.0](LICENSE).

## Entorno de desarrollo

```bash
python -m venv .venv && source .venv/bin/activate
pip install -c constraints.txt -e ".[test]"
```

`constraints.txt` fija las versiones con las que se construye la imagen Docker; úsalo también en
local para probar lo mismo que se publica. Algunos análisis necesitan herramientas del sistema
(`nmap`, `shellcheck`…): ver la sección «Herramientas del sistema recomendadas» del
[README](README.md).

Prueba los análisis solo contra equipos y redes propios o con autorización expresa.

## Antes de mandar un PR

```bash
ruff check cyberhound/ tests/
mypy cyberhound/
pytest tests/ --timeout=60
bandit -r cyberhound/ -x cyberhound/ui/ --severity-level medium --confidence-level medium
```

Es lo que ejecuta el CI, que además repite la suite en Python 3.11 a 3.15 y contra PostgreSQL 16
(`CH_DB_URL=postgresql://… pytest tests/`). Si tocas la interfaz, pasa también la batería en
navegador de [`scripts/e2e/`](scripts/e2e/README.md).

- Todo cambio de comportamiento lleva su test. Si corriges un fallo, añade primero un test que
  falle con el código anterior.
- Una ruta nueva de la API va en OpenAPI y con su permiso; los tests de coherencia
  (`tests/test_consistency.py`) lo comprueban.
- Las correcciones automáticas deben poder deshacerse y dejar el sistema como estaba.
- Una dependencia nueva o actualizada se fija también en `constraints.txt`.
- Nada de datos reales en tests, ejemplos ni capturas: ni IPs, ni nombres, ni dominios.
- Añade el cambio a la sección «Sin publicar» de [CHANGELOG.md](CHANGELOG.md).

## Estilo

`ruff check` y `mypy` sin avisos. Comentarios y documentación en español; los comentarios explican
el porqué, no el qué.
