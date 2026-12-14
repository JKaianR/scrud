"""Validaciones del lado del servidor (nunca confiar solo en el cliente)."""
import re

PATRON_CORREO = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
# Se incluyen espacios para permitir nombres compuestos (ej. María Fernanda López)
PATRON_NOMBRE = re.compile(r"^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ'. -]+$")


def _texto(valor):
    """Normaliza valores a string sin espacios en los extremos."""
    return str(valor).strip() if valor is not None else ""


def validar_baul(datos: dict) -> dict:
    """Valida los campos requeridos para crear o actualizar un registro del baúl."""
    errores = {}
    plataforma = _texto(datos.get("plataforma"))
    usuario = _texto(datos.get("usuario"))
    clave = datos.get("clave")

    if not plataforma:
        errores["plataforma"] = "La plataforma es obligatoria."
    elif len(plataforma) < 2 or len(plataforma) > 80:
        errores["plataforma"] = "La plataforma debe tener entre 2 y 80 caracteres."

    if not usuario:
        errores["usuario"] = "El usuario es obligatorio."
    elif len(usuario) > 80:
        errores["usuario"] = "El usuario no puede superar 80 caracteres."

    if not clave:
        errores["clave"] = "La clave es obligatoria."
    elif len(str(clave)) > 64:
        errores["clave"] = "La clave no puede superar 64 caracteres."

    try:
        if int(datos.get("id_usuario")) < 1:
            raise ValueError
    except (TypeError, ValueError):
        errores["id_usuario"] = "Debes indicar el usuario propietario."

    return errores


def validar_usuario(datos: dict) -> dict:
    """Valida nombre, correo y política de contraseña para registro de usuarios."""
    errores = {}
    nombre = _texto(datos.get("nombre"))
    correo = _texto(datos.get("correo")).lower()
    clave = datos.get("clave") or ""

    if not nombre:
        errores["nombre"] = "El nombre es obligatorio."
    elif len(nombre) < 3 or len(nombre) > 80:
        errores["nombre"] = "El nombre debe tener entre 3 y 80 caracteres."
    elif not PATRON_NOMBRE.match(nombre):
        errores["nombre"] = "El nombre solo puede contener letras y espacios."

    if not correo:
        errores["correo"] = "El correo es obligatorio."
    elif len(correo) > 100 or not PATRON_CORREO.match(correo):
        errores["correo"] = "El correo no tiene un formato válido."

    if not clave:
        errores["clave"] = "La clave es obligatoria."
    elif len(clave) < 8 or len(clave) > 64:
        errores["clave"] = "La clave debe tener entre 8 y 64 caracteres."
    elif not (
        re.search(r"[a-z]", clave)
        and re.search(r"[A-Z]", clave)
        and re.search(r"\d", clave)
    ):
        errores["clave"] = "La clave debe incluir mayúscula, minúscula y número."

    return errores