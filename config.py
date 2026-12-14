"""Configuración central del backend cargada desde variables de entorno (.env)."""
import os
from dotenv import load_dotenv

load_dotenv()

DB = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "gestor_contrasena"),
}

# Llave Fernet (AES) para cifrar y descifrar las claves del baúl
CLAVE_SECRETA = os.getenv("CLAVE_SECRETA", "")

# Orígenes permitidos para peticiones desde el navegador
CORS_ORIGINS = [
    origen.strip()
    for origen in os.getenv("CORS_ORIGINS", "*").split(",")
    if origen.strip()
]