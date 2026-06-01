"""
=================================================================
MÓDULO SHA256
=================================================================
Funciones para cálculo de hash SHA256 usando la librería estándar
de Python. SHA256 es un algoritmo criptográfico de la familia SHA-2
que produce un hash de 256 bits (32 bytes).

Aplicaciones:
- Hash de contraseñas (con salt)
- Verificación de integridad
- Generación de firmas

Nota: Este módulo usa hashlib.sha256 de la librería estándar.
Para propósitos educativos, existe crypto/hmac_sha256.py que
implementa HMAC manualmente desde cero.

Autor: Aguirre Arias Galvis
=================================================================
"""

import hashlib


def sha256(message: bytes) -> bytes:
    """
    Calcula el hash SHA256 de un mensaje.
    
    Args:
        message: Mensaje a hashear (bytes)
    
    Returns:
        bytes: Hash SHA256 (32 bytes / 256 bits)
    
    Ejemplo:
        >>> msg = b"contraseña123"
        >>> hash_result = sha256(msg)
        >>> len(hash_result)
        32
    """
    return hashlib.sha256(message).digest()


def hexdigest(message: bytes) -> str:
    """
    Calcula el hash SHA256 y lo retorna en formato hexadecimal.
    
    Args:
        message: Mensaje a hashear (bytes)
    
    Returns:
        str: Hash SHA256 en formato hexadecimal (64 caracteres)
    
    Ejemplo:
        >>> msg = b"contraseña123"
        >>> resultado = hexdigest(msg)
        >>> print(resultado)
        'cc56c5f7949e0c1b4c...' (64 caracteres hex)
    """
    return hashlib.sha256(message).hexdigest()
