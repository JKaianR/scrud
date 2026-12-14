"""Conexión a MySQL mediante PyMySQL con manejo seguro de transacciones."""
from contextlib import contextmanager
import pymysql
from pymysql.constants import CLIENT
from config import DB


def conectar():
    """Abre una conexión nueva devolviendo filas como diccionarios."""
    return pymysql.connect(
        host=DB["host"],
        port=DB["port"],
        user=DB["user"],
        password=DB["password"],
        database=DB["database"],
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        client_flag=CLIENT.FOUND_ROWS,
    )


@contextmanager
def cursor(commit=False):
    """Confirma cambios si commit=True, hace rollback en error y cierra siempre."""
    conn = conectar()
    cur = conn.cursor()
    try:
        yield cur
        if commit:
            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
        conn.close()