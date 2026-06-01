"""
=================================================================
SERVICIO HMAC - Firma y Verificación de Mensajes
=================================================================
Módulo para generar y validar HMAC-SHA256 utilizando la librería
estándar de Python. El HMAC se usa para garantizar la integridad
de mensajes y la autenticación.

Seguridad:
- Utiliza SHA256 como función hash
- Incluye protección contra timing attacks
- La clave secreta se carga desde archivo o variable de entorno

Autor: Aguirre Arias Galvis
=================================================================
"""

import hmac
import hashlib
import os

# ===============================================================
# CARGA DE CLAVE DEL SERVIDOR
# ===============================================================

def load_server_key():
    """
    Carga la clave secreta del servidor para HMAC.
    Prioridades:
    1. Archivo server.key en la raíz del proyecto
    2. Variable de entorno HMAC_SERVER_KEY
    3. Fallback para desarrollo (NO usar en producción)
    
    Returns:
        bytes: Clave del servidor para usar en HMAC
    """
    key_path = os.path.join(os.path.dirname(__file__), '..', 'server.key')
    
    # Opción 1: Cargar desde archivo server.key
    if os.path.exists(key_path):
        with open(key_path, 'r') as f:
            key_hex = f.read().strip()
            return bytes.fromhex(key_hex)
    
    # Opción 2: Cargar desde variable de entorno
    env_key = os.environ.get('HMAC_SERVER_KEY')
    if env_key:
        if isinstance(env_key, str):
            return env_key.encode('utf-8')
        return env_key
    
    # Opción 3: Fallback para desarrollo (INSEGURO)
    print("⚠ ADVERTENCIA: Usando clave por defecto. Configura server.key en producción.")
    return b'clave_super_secreta_Para?asegurar_asegurando'


# Cargar clave del servidor al iniciar el módulo
SERVER_KEY = load_server_key()


# ===============================================================
# FUNCIONES DE FIRMA Y VERIFICACIÓN
# ===============================================================

def sign_message(message: bytes) -> str:
    """
    Firma un mensaje usando HMAC-SHA256 con la clave del servidor.
    
    Args:
        message: Mensaje a firmar (bytes)
    
    Returns:
        str: HMAC en formato hexadecimal
    
    Ejemplo:
        >>> msg = b"usuario|2026-05-31T12:00:00Z"
        >>> hmac_valor = sign_message(msg)
        >>> print(hmac_valor)
        'a1b2c3d4e5f6...'
    """
    h = hmac.new(SERVER_KEY, message, hashlib.sha256)
    return h.hexdigest()


def verify_message(message: bytes, hmac_hex: str) -> bool:
    """
    Verifica que un HMAC sea válido para un mensaje dado.
    Utiliza comparación segura contra timing attacks (hmac.compare_digest).
    
    Args:
        message: Mensaje original (bytes)
        hmac_hex: HMAC a verificar en formato hexadecimal (str)
    
    Returns:
        bool: True si el HMAC es válido, False en caso contrario
    
    Ejemplo:
        >>> msg = b"usuario|2026-05-31T12:00:00Z"
        >>> hmac_valor = "a1b2c3d4e5f6..."
        >>> es_valido = verify_message(msg, hmac_valor)
        >>> print(es_valido)
        True
    """
    expected_hmac = sign_message(message)
    # hmac.compare_digest evita timing attacks
    return hmac.compare_digest(expected_hmac, hmac_hex)


def hmac_sha256(key: bytes, message: bytes) -> str:
    """
    Calcula HMAC-SHA256 de un mensaje con una clave personalizada.
    (Diferente de sign_message que usa la clave del servidor)
    
    Args:
        key: Clave para el HMAC (bytes)
        message: Mensaje a autenticar (bytes)
    
    Returns:
        str: HMAC en formato hexadecimal
    
    Ejemplo:
        >>> clave = b"mi_clave_secreta"
        >>> msg = b"mensaje importante"
        >>> resultado = hmac_sha256(clave, msg)
        >>> print(resultado)
        'f1e2d3c4b5a6...'
    """
    h = hmac.new(key, message, hashlib.sha256)
    return h.hexdigest()
