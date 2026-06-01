"""
=================================================================
MÓDULO DE BASE DE DATOS - Usuarios y Autenticación
=================================================================
Módulo que maneja todas las operaciones con la base de datos SQLite:
- Inicialización de tabla de usuarios
- Registro de nuevos usuarios
- Recuperación de datos de usuarios
- Listado de todos los usuarios

Estructura de la tabla 'users':
- id: Identificador único (autoincremental)
- username: Nombre de usuario (único)
- password_hash: Hash SHA256 de la contraseña
- salt: Salt aleatorio para la contraseña (32 bytes)
- created_at: Marca de tiempo de creación (ISO format)

Seguridad:
- Contraseñas no se almacenan en texto plano
- Cada contraseña tiene su propio salt aleatorio
- Validación de entrada antes de guardar

Autor: Aguirre Arias Galvis
=================================================================
"""

import sqlite3
import os
import binascii
from datetime import datetime
import hashlib

# Ruta a la base de datos
DB_FILENAME = os.path.join(os.path.dirname(__file__), '..', 'users.db')


def get_conn():
    """
    Obtiene una conexión a la base de datos SQLite.
    
    Returns:
        sqlite3.Connection: Conexión a la BD users.db
    """
    return sqlite3.connect(DB_FILENAME)


def init_db(populate=True):
    """
    Inicializa la base de datos creando la tabla de usuarios.
    Opcionalmente, carga 10 usuarios de prueba.
    
    Args:
        populate (bool): Si True, carga 10 usuarios de ejemplo
    
    Usuarios de prueba:
        - alice / AlicePass123
        - bob / BobSecure456
        - charlie / Charlie789!
        - diana / Diana@2024
        - eve / EveHacker$$
        - frank / Frank#Pass1
        - grace / Grace_2024
        - henry / Henry!Secure
        - iris / Iris@Pass99
        - jack / Jack$2024!
    """
    conn = get_conn()
    cur = conn.cursor()
    
    # =========================================================
    # CREAR TABLA DE USUARIOS
    # =========================================================
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    ''')
    conn.commit()
    
    # =========================================================
    # CARGAR USUARIOS DE PRUEBA
    # =========================================================
    if populate:
        users = [
            ('alice', 'AlicePass123'),
            ('bob', 'BobSecure456'),
            ('charlie', 'Charlie789!'),
            ('diana', 'Diana@2024'),
            ('eve', 'EveHacker$$'),
            ('frank', 'Frank#Pass1'),
            ('grace', 'Grace_2024'),
            ('henry', 'Henry!Secure'),
            ('iris', 'Iris@Pass99'),
            ('jack', 'Jack$2024!')
        ]
        for u, p in users:
            try:
                register_user(u, p, conn)
            except Exception:
                # Si el usuario ya existe, ignorar el error
                pass
    
    conn.close()


def get_user(username):
    """
    Obtiene los datos de un usuario de la base de datos.
    
    Args:
        username: Nombre de usuario a buscar
    
    Returns:
        tuple: (id, username, password_hash, salt, created_at) si existe
        None: Si el usuario no existe
    """
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        'SELECT id, username, password_hash, salt, created_at FROM users WHERE username = ?',
        (username,)
    )
    row = cur.fetchone()
    conn.close()
    return row


def register_user(username, password, conn=None):
    """
    Registra un nuevo usuario en la base de datos.
    
    Proceso de seguridad:
    1. Validar username no esté vacío
    2. Validar contraseña tiene mínimo 6 caracteres
    3. Generar salt aleatorio (32 bytes)
    4. Calcular hash: SHA256(password + salt)
    5. Almacenar hash y salt en hexadecimal
    6. Guardar timestamp de creación
    
    Args:
        username: Nombre de usuario (único)
        password: Contraseña (mínimo 6 caracteres)
        conn: Conexión a BD (opcional, se crea si no se proporciona)
    
    Raises:
        ValueError: Si validación falla o usuario ya existe
    
    Ejemplo:
        >>> register_user('carlos', 'MiPassword123')
        # Usuario registrado exitosamente
    """
    close = False
    if conn is None:
        conn = get_conn()
        close = True
    
    cur = conn.cursor()
    
    # =========================================================
    # VALIDACIÓN 1: Username no vacío
    # =========================================================
    if not username or not username.strip():
        if close:
            conn.close()
        raise ValueError("El nombre de usuario no puede estar vacío")
    
    # =========================================================
    # VALIDACIÓN 2: Contraseña mínimo 6 caracteres
    # =========================================================
    if len(password) < 6:
        if close:
            conn.close()
        raise ValueError("La contraseña debe tener al menos 6 caracteres")
    
    # =========================================================
    # PASO 1: Generar salt aleatorio
    # =========================================================
    # Salt de 32 bytes = 256 bits
    salt = os.urandom(32)
    
    # =========================================================
    # PASO 2: Calcular hash SHA256(password + salt)
    # =========================================================
    p_hash = hashlib.sha256(password.encode('utf-8') + salt).digest()
    
    # =========================================================
    # PASO 3: Convertir a hexadecimal para almacenar
    # =========================================================
    salt_hex = binascii.hexlify(salt).decode()
    hash_hex = binascii.hexlify(p_hash).decode()
    
    # =========================================================
    # PASO 4: Timestamp de creación
    # =========================================================
    ts = datetime.utcnow().isoformat() + 'Z'
    
    # =========================================================
    # PASO 5: Insertar en base de datos
    # =========================================================
    try:
        cur.execute('''
            INSERT INTO users (username, password_hash, salt, created_at)
            VALUES (?, ?, ?, ?)
        ''', (username, hash_hex, salt_hex, ts))
        
        conn.commit()
    except sqlite3.IntegrityError as e:
        if close:
            conn.close()
        # Manejar error de usuario duplicado
        if 'UNIQUE constraint failed: users.username' in str(e):
            raise ValueError(f"El usuario '{username}' ya está registrado")
        else:
            raise ValueError("Error al registrar el usuario")
    except Exception as e:
        if close:
            conn.close()
        raise ValueError(f"Error inesperado: {str(e)}")
    
    if close:
        conn.close()


def list_users():
    """
    Lista todos los usuarios registrados en la base de datos.
    Útil para propósitos administrativos y de visualización.
    
    Returns:
        list: Lista de tuplas (id, username, password_hash, salt, created_at)
    
    Ejemplo:
        >>> users = list_users()
        >>> for uid, uname, hash, salt, created in users:
        ...     print(f"{uname}: {created}")
    """
    conn = get_conn()
    cur = conn.cursor()
    cur.execute('SELECT id, username, password_hash, salt, created_at FROM users ORDER BY id')
    rows = cur.fetchall()
    conn.close()
    return rows
