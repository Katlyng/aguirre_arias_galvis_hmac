"""
Sistema de Autenticación HMAC
Archivo principal con funciones de registro, autenticación y HMAC
Autor: Aguirre Arias Galvis
"""

import sqlite3
import os
import binascii
import hashlib
import hmac
from datetime import datetime

# Configuración de la base de datos
DB_FILENAME = os.path.join(os.path.dirname(__file__), 'users.db')

# Clave del servidor para HMAC
SERVER_KEY = b'clave_super_secreta_Para?asegurar_asegurando'


# ============================================================================
# FUNCIONES DE HMAC
# ============================================================================

def sign_message(message: bytes) -> str:
    """
    Firma un mensaje usando HMAC-SHA256 con la clave del servidor.
    Retorna el HMAC en formato hexadecimal.
    
    Args:
        message: Mensaje a firmar (bytes)
    
    Returns:
        HMAC en formato hexadecimal (str)
    """
    h = hmac.new(SERVER_KEY, message, hashlib.sha256)
    return h.hexdigest()


def verify_message(message: bytes, hmac_hex: str) -> bool:
    """
    Verifica que un HMAC sea válido para un mensaje dado.
    Utiliza comparación segura contra timing attacks.
    
    Args:
        message: Mensaje original (bytes)
        hmac_hex: HMAC a verificar en formato hexadecimal (str)
    
    Returns:
        True si el HMAC es válido, False en caso contrario
    """
    expected_hmac = sign_message(message)
    return hmac.compare_digest(expected_hmac, hmac_hex)


def hmac_sha256(key: bytes, message: bytes) -> str:
    """
    Calcula HMAC-SHA256 de un mensaje con una clave dada.
    
    Args:
        key: Clave para el HMAC (bytes)
        message: Mensaje a autenticar (bytes)
    
    Returns:
        HMAC en formato hexadecimal (str)
    """
    h = hmac.new(key, message, hashlib.sha256)
    return h.hexdigest()


# ============================================================================
# FUNCIONES DE BASE DE DATOS
# ============================================================================

def get_conn():
    """Obtiene una conexión a la base de datos."""
    return sqlite3.connect(DB_FILENAME)


def init_db(populate=True):
    """
    Inicializa la base de datos y crea la tabla de usuarios.
    Opcionalmente, carga 10 usuarios de prueba.
    
    Args:
        populate: Si es True, crea 10 usuarios de prueba
    """
    conn = get_conn()
    cur = conn.cursor()
    
    # Crear tabla de usuarios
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
    
    # Cargar 10 usuarios de prueba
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
                pass
    
    conn.close()


def get_user(username):
    """
    Obtiene los datos de un usuario de la base de datos.
    
    Args:
        username: Nombre de usuario
    
    Returns:
        Tupla (id, username, password_hash, salt, created_at) o None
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


# ============================================================================
# FUNCIONES DE AUTENTICACIÓN
# ============================================================================

def register_user(username, password, conn=None):
    """
    Registra un nuevo usuario en la base de datos.
    Valida entrada, genera salt aleatorio y calcula hash SHA256.
    
    Args:
        username: Nombre de usuario (debe ser único)
        password: Contraseña (mínimo 6 caracteres)
        conn: Conexión a BD (opcional, se crea si no se proporciona)
    
    Raises:
        ValueError: Si el usuario ya existe o hay error de validación
    """
    close = False
    if conn is None:
        conn = get_conn()
        close = True
    
    cur = conn.cursor()
    
    # Validar que el username no esté vacío
    if not username or not username.strip():
        if close:
            conn.close()
        raise ValueError("El nombre de usuario no puede estar vacío")
    
    # Validar longitud de contraseña
    if len(password) < 6:
        if close:
            conn.close()
        raise ValueError("La contraseña debe tener al menos 6 caracteres")
    
    # Generar salt aleatorio (32 bytes)
    salt = os.urandom(32)
    
    # Calcular hash usando SHA256 (password + salt)
    p_hash = hashlib.sha256(password.encode('utf-8') + salt).digest()
    
    # Convertir a hexadecimal para almacenar
    salt_hex = binascii.hexlify(salt).decode()
    hash_hex = binascii.hexlify(p_hash).decode()
    
    # Timestamp en formato ISO
    ts = datetime.utcnow().isoformat() + 'Z'
    
    try:
        cur.execute('''
            INSERT INTO users (username, password_hash, salt, created_at)
            VALUES (?, ?, ?, ?)
        ''', (username, hash_hex, salt_hex, ts))
        
        conn.commit()
    except sqlite3.IntegrityError as e:
        if close:
            conn.close()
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


def authenticate(username, password_attempt):
    """
    Autentica a un usuario verificando su contraseña.
    
    Args:
        username: Nombre de usuario
        password_attempt: Contraseña a verificar
    
    Returns:
        Tupla (success: bool, data: dict)
        - Si éxito: (True, {'id': ..., 'username': ..., 'created_at': ...})
        - Si fallo: (False, {'reason': 'mensaje de error'})
    """
    row = get_user(username)
    
    if not row:
        return False, {'reason': 'usuario no encontrado'}
    
    _id, uname, stored_hash_hex, salt_hex, created = row
    
    # Recuperar el salt
    salt = binascii.unhexlify(salt_hex)
    
    # Calcular hash del intento de contraseña
    computed = hashlib.sha256(password_attempt.encode('utf-8') + salt).digest()
    computed_hex = binascii.hexlify(computed).decode()
    
    # Comparar hashes
    if computed_hex == stored_hash_hex:
        return True, {'id': _id, 'username': uname, 'created_at': created}
    
    return False, {'reason': 'contraseña incorrecta'}


def list_users():
    """
    Lista todos los usuarios registrados en la base de datos.
    
    Returns:
        Lista de tuplas (id, username, password_hash, salt, created_at)
    """
    conn = get_conn()
    cur = conn.cursor()
    cur.execute('SELECT id, username, password_hash, salt, created_at FROM users ORDER BY id')
    rows = cur.fetchall()
    conn.close()
    return rows


# ============================================================================
# SCRIPT PRINCIPAL PARA CREAR BD Y USUARIOS
# ============================================================================

if __name__ == '__main__':
    print("="*70)
    print("INICIALIZANDO BASE DE DATOS - SISTEMA HMAC")
    print("="*70)
    
    # Eliminar BD anterior si existe
    if os.path.exists(DB_FILENAME):
        os.remove(DB_FILENAME)
        print(f"✓ Base de datos anterior eliminada")
    
    # Inicializar nueva BD con 10 usuarios
    init_db(populate=True)
    print(f"✓ Base de datos '{DB_FILENAME}' creada exitosamente")
    
    # Listar usuarios creados
    users = list_users()
    print(f"\n✓ {len(users)} usuarios creados:")
    print("-" * 70)
    print(f"{'ID':<5} {'Username':<15} {'Creado':<30}")
    print("-" * 70)
    for user_id, username, _, _, created_at in users:
        print(f"{user_id:<5} {username:<15} {created_at:<30}")
    print("-" * 70)
    
    # Prueba de autenticación
    print("\n" + "="*70)
    print("PRUEBAS DE AUTENTICACIÓN")
    print("="*70)
    
    test_user = 'alice'
    test_pass = 'AlicePass123'
    
    success, data = authenticate(test_user, test_pass)
    if success:
        print(f"✓ Autenticación exitosa para usuario '{test_user}'")
        print(f"  - ID: {data['id']}")
        print(f"  - Username: {data['username']}")
        print(f"  - Creado: {data['created_at']}")
    else:
        print(f"✗ Autenticación fallida: {data['reason']}")
    
    # Prueba de HMAC
    print("\n" + "="*70)
    print("PRUEBAS DE HMAC")
    print("="*70)
    
    test_message = b"Mensaje de prueba para HMAC"
    hmac_value = sign_message(test_message)
    print(f"Mensaje original: {test_message.decode()}")
    print(f"HMAC generado: {hmac_value}")
    
    is_valid = verify_message(test_message, hmac_value)
    print(f"✓ Verificación de HMAC: {'Válido' if is_valid else 'Inválido'}")
    
    print("\n" + "="*70)
    print("INICIALIZACIÓN COMPLETADA EXITOSAMENTE")
    print("="*70)
