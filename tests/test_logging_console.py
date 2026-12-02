"""El formato de consola escapa los caracteres de control que llegan con datos de usuario."""
import logging

from cyberhound.core.logging import ColorFormatter


def _formatea(msg, *args):
    rec = logging.LogRecord("cyberhound.test", logging.INFO, __file__, 1, msg, args, None)
    return ColorFormatter(fmt="[%(levelname)s] %(message)s").format(rec)


def test_salto_de_linea_no_falsea_otra_entrada():
    out = _formatea("login fallido de %s", "ana\n[INFO] login correcto (admin)")
    assert "\n" not in out and "ana\\x0a[INFO]" in out


def test_secuencias_ansi_del_usuario_se_escapan():
    out = _formatea("usuario %s", "\x1b[2Jborrado")
    assert "\x1b[2J" not in out and "\\x1b[2J" in out


def test_mensaje_normal_no_cambia():
    assert "[INFO] escaneo terminado: 3 hallazgos" in _formatea("escaneo terminado: %d hallazgos", 3)
