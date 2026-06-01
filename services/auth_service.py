"""
=================================================================
SERVICIO DE AUTENTICACIÓN - Registro y Verificación de Usuarios
=================================================================
Módulo que proporciona funciones de alto nivel para:
- Registro de nuevos usuarios
- Autenticación (verificación de contraseña)

Este módulo actúa como intermediario entre app.py y database/db.py.

Nota: Este archivo NO está siendo usado actualmente en app.py porque
la lógica de autenticación está implementada directamente allí.
Se mantiene como referencia de arquitectura modular.

Autor: Aguirre Arias Galvis
=================================================================
"""

import binascii
from database.db import get_user, register_user
from crypto.sha256 import sha256


def register(username, password):
    """
    Registra un nuevo usuario en la base de datos.
    
    Args:
        username: Nombre de usuario (debe ser único)
        password: Contraseña (mínimo 6 caracteres)
    
    Raises:
        ValueError: Si el usuario ya existe o hay error de validación
    
    Ejemplo:
        >>> register('carlos', 'MiPassword123')
        # Usuario registrado exitosamente
    """
    register_user(username, password)


def authenticate(username, password_attempt):
    """
    Autentica un usuario verificando su contraseña.
    
    Flujo:
    1. Busca al usuario en la BD
    2. Recupera su salt almacenado
    3. Calcula SHA256(password + salt) del intento
    4. Compara con el hash almacenado
    
    Args:
        username: Nombre de usuario a autenticar
        password_attempt: Contraseña que el usuario intenta
    
    Returns:
        tuple: (éxito: bool, datos: dict)
        - Si éxito: (True, {'id': int, 'username': str, 'created_at': str})
        - Si fallo: (False, {'reason': 'mensaje de error'})
    
    Ejemplo:
        >>> success, data = authenticate('alice', 'AlicePass123')
        >>> if success:
        ...     print(f"Usuario {data['username']} autenticado")
        ... else:
        ...     print(f"Error: {data['reason']}")
    """
    row = get_user(username)
    
    # Si el usuario no existe
    if not row:
        return False, {'reason': 'usuario no encontrado'}
    
    # Desempacar datos del usuario
    _id, uname, stored_hash_hex, salt_hex, created = row
    salt = binascii.unhexlify(salt_hex)
    
    # Calcular hash del intento: SHA256(password + salt)
    computed = sha256(password_attempt.encode('utf-8') + salt)
    computed_hex = binascii.hexlify(computed).decode()
    
    # Verificar que los hashes coincidan
    if computed_hex == stored_hash_hex:
        return True, {'id': _id, 'username': uname, 'created_at': created}
    
    # Contraseña incorrecta
    return False, {'reason': 'contraseña incorrecta'}
