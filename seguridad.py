"""Cifrado reversible (Fernet) para el baúl y hash bcrypt para usuarios."""
import bcrypt
from cryptography.fernet import Fernet, InvalidToken
from config import CLAVE_SECRETA

if not CLAVE_SECRETA:
    raise RuntimeError(
        'Falta CLAVE_SECRETA en backend/.env. Genérala con: '
        'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
    )

_fernet = Fernet(CLAVE_SECRETA.encode("utf-8"))


def encriptar(texto: str) -> str:
    """Convierte una clave en texto plano a un token cifrado."""
    return _fernet.encrypt(texto.encode("utf-8")).decode("utf-8")


def desencriptar(token: str):
    """Intenta descifrar un token; si falla o cambió la llave, retorna None."""
    try:
        return _fernet.decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, AttributeError):
        return None


def hashear_clave(clave: str) -> str:
    """Genera un hash bcrypt para la contraseña de acceso del usuario."""
    return bcrypt.hashpw(clave.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verificar_clave(clave: str, hash_guardado: str) -> bool:
    """Compara una clave en texto plano con su hash bcrypt."""
    return bcrypt.checkpw(clave.encode("utf-8"), hash_guardado.encode("utf-8"))