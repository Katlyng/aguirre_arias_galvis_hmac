"""
=================================================================
IMPLEMENTACIÓN MANUAL DE HMAC-SHA256
=================================================================
Implementación educativa de HMAC (Hash-based Message Authentication Code)
usando SHA256. Este módulo implementa HMAC desde cero para propósitos
de aprendizaje.

HMAC es un algoritmo que combina:
- Una función hash (SHA256)
- Una clave secreta

Garantiza:
- Autenticidad del mensaje
- Integridad del mensaje
- No repudio (usando clave privada)

Algoritmo HMAC-SHA256:
1. Si la clave > tamaño de bloque (64 bytes): hashearla
2. Rellenar clave a tamaño de bloque con ceros
3. Calcular inner_pad (XOR con 0x36)
4. Calcular outer_pad (XOR con 0x5c)
5. HMAC = SHA256(outer_pad || SHA256(inner_pad || mensaje))

Nota: Para producción, usar hmac de librería estándar en hmac_service.py

Autor: Aguirre Arias Galvis
=================================================================
"""

from .sha256 import sha256
import binascii


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """
    Implementa HMAC-SHA256 manualmente usando SHA256.
    
    Args:
        key: Clave secreta (bytes)
        message: Mensaje a autenticar (bytes)
    
    Returns:
        bytes: HMAC SHA256 (32 bytes)
    
    Proceso:
        1. Ajustar tamaño de la clave al tamaño de bloque (64 bytes)
        2. Crear dos pads: inner_pad (0x36) y outer_pad (0x5c)
        3. Calcular: HMAC = SHA256(outer_pad || SHA256(inner_pad || msg))
    
    Ejemplo:
        >>> clave = b"mi_clave_secreta"
        >>> msg = b"mensaje importante"
        >>> resultado = hmac_sha256(clave, msg)
        >>> print(len(resultado))
        32
    """
    # Tamaño de bloque de SHA256 (en bytes)
    block_size = 64
    
    # Si la clave es más larga que el tamaño de bloque, hashearla
    if len(key) > block_size:
        key = sha256(key)
    
    # Rellenar la clave con ceros hasta el tamaño de bloque
    if len(key) < block_size:
        key = key + b'\x00' * (block_size - len(key))
    
    # =========================================================
    # PASO 1: Calcular inner_pad (key XOR 0x36)
    # =========================================================
    # 0x36 = 00110110 (patrón para inner padding)
    i_key_pad = bytes((b ^ 0x36) for b in key)
    
    # =========================================================
    # PASO 2: Calcular outer_pad (key XOR 0x5c)
    # =========================================================
    # 0x5c = 01011100 (patrón para outer padding)
    o_key_pad = bytes((b ^ 0x5c) for b in key)
    
    # =========================================================
    # PASO 3: Calcular SHA256(inner_pad || mensaje)
    # =========================================================
    inner = sha256(i_key_pad + message)
    
    # =========================================================
    # PASO 4: Calcular SHA256(outer_pad || SHA256(inner))
    # =========================================================
    outer = sha256(o_key_pad + inner)
    
    return outer


def hexdigest(key: bytes, message: bytes) -> str:
    """
    Calcula HMAC-SHA256 y lo retorna en formato hexadecimal.
    
    Args:
        key: Clave secreta (bytes)
        message: Mensaje a autenticar (bytes)
    
    Returns:
        str: HMAC SHA256 en formato hexadecimal (64 caracteres)
    
    Ejemplo:
        >>> clave = b"mi_clave"
        >>> msg = b"mensaje"
        >>> resultado = hexdigest(clave, msg)
        >>> print(resultado)
        'a1b2c3d4e5f6...' (64 caracteres hex)
    """
    return binascii.hexlify(hmac_sha256(key, message)).decode()
