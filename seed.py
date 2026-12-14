"""Carga registros iniciales en el baúl cifrando cada clave antes de insertar."""
from database import cursor
from seguridad import encriptar

EJEMPLOS = [
    ("Sofia plus", "jose", "1234"),
    ("Sofia plus1", "jose1", "1234"),
    ("uniminuto", "tetris", "fff"),
    ("udemy", "Luis Soto", "123"),
    ("Facebook", "Santander Cantillo", "1234"),
    ("Git hub", "Josedmh", "1234"),
]

if __name__ == "__main__":
    with cursor(commit=True) as cur:
        cur.execute("SELECT id_usuario FROM usuarios ORDER BY id_usuario LIMIT 1")
        fila = cur.fetchone()
        if not fila:
            raise RuntimeError("No hay usuarios en la BD. Ejecuta primero gestor_contrasena.sql.")

        propietario = fila["id_usuario"]
        for plataforma, usuario, clave in EJEMPLOS:
            cur.execute(
                """
                INSERT IGNORE INTO baul (id_usuario, Plataforma, usuario, clave)
                VALUES (%s, %s, %s, %s)
                """,
                (propietario, plataforma, usuario, encriptar(clave)),
            )

    print(f"Se cargaron {len(EJEMPLOS)} registros de ejemplo (cifrados).")