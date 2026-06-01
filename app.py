"""
=================================================================
SISTEMA DE AUTENTICACIÓN CON HMAC Y SHA256
=================================================================
Aplicación web Flask que implementa:
- Registro seguro de usuarios con hash SHA256 + salt
- Autenticación con verificación de contraseñas
- Generación y validación de HMAC (Hash-based Message Authentication Code)
- Almacenamiento seguro en SQLite

Flujo de seguridad:
1. Registro: password + salt aleatorio → SHA256 → almacenado en BD
2. Autenticación: verifica que el hash coincida
3. HMAC: firma mensajes para garantizar integridad

Autor: Aguirre Arias Galvis
=================================================================
"""

import os
import sqlite3
import binascii
import hashlib
from flask import Flask, render_template, request, redirect, url_for, flash
from services.hmac_service import sign_message, verify_message
from database.db import init_db, list_users, register_user
from datetime import datetime

# Ruta a la base de datos SQLite
DB_PATH = os.path.join(os.path.dirname(__file__), 'users.db')

# Inicializar aplicación Flask
app = Flask(__name__)
app.secret_key = os.urandom(16)


# ===============================================================
# FUNCIONES AUXILIARES
# ===============================================================

def process_registration(username, password, redirect_route):
    """
    Procesa el registro de un nuevo usuario.
    
    Args:
        username: Nombre de usuario
        password: Contraseña (mínimo 6 caracteres)
        redirect_route: Ruta a la que redirigir después del registro
    
    Returns:
        tuple: (tipo_mensaje, descripción)
    """
    try:
        register_user(username, password)
        return 'success', f'Usuario {username} registrado exitosamente'
    except ValueError as e:
        return 'error', str(e)
    except Exception as e:
        return 'error', 'Error al registrar usuario. Intenta nuevamente.'


def log_failed_authentication(username, reason):
    """
    Registra en consola un intento de autenticación fallido.
    
    Args:
        username: Nombre de usuario que intentó autenticarse
        reason: Razón del fallo (usuario no existe, contraseña incorrecta, etc.)
    """
    ts = datetime.utcnow().isoformat() + "Z"
    print("\n" + "="*60)
    print("INTENTO DE AUTENTICACIÓN FALLIDO")
    print("="*60)
    print(f"Usuario:        {username}")
    print(f"Timestamp:      {ts}")
    print(f"Razón:          {reason}")
    print("="*60 + "\n")


def log_successful_authentication(username, mensaje_autenticacion, hmac_generado):
    """
    Registra en consola un intento de autenticación exitoso.
    
    Args:
        username: Nombre de usuario autenticado
        mensaje_autenticacion: Mensaje que se firmó (username|timestamp)
        hmac_generado: HMAC generado como firma del mensaje
    """
    ts = datetime.utcnow().isoformat() + "Z"
    print("\n" + "="*60)
    print("AUTENTICACIÓN EXITOSA")
    print("="*60)
    print(f"Usuario:                {username}")
    print(f"Timestamp:              {ts}")
    print(f"Mensaje autenticado:    {mensaje_autenticacion}")
    print(f"HMAC generado:          {hmac_generado}")
    print("="*60 + "\n")


# ===============================================================
# RUTAS WEB
# ===============================================================

@app.route('/', methods=['GET', 'POST'])
def index():
    """
    Página de inicio - permite registro rápido de usuarios.
    GET: Muestra formulario de registro
    POST: Procesa el registro del usuario
    """
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        
        msg_type, msg_text = process_registration(username, password, 'index')
        flash(msg_text, msg_type)
        return redirect(url_for('index'))
    
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register_route():
    """
    Página de registro - formulario dedicado para crear nuevas cuentas.
    GET: Muestra formulario de registro
    POST: Procesa el registro del usuario
    """
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        
        msg_type, msg_text = process_registration(username, password, 'register_route')
        flash(msg_text, msg_type)
        return redirect(url_for('register_route'))
    
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Página de autenticación de usuarios.
    
    Flujo de autenticación:
    1. Recupera usuario y salt de la BD
    2. Calcula SHA256(password + salt)
    3. Compara con el hash almacenado
    4. Si es válido, genera HMAC de autenticación
    5. Permite validar HMAC manual (para demostraciones)
    
    GET: Muestra formulario de login
    POST: Procesa autenticación del usuario
    """
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        hmac_manual = request.form.get('hmac_manual', '').strip()
        
        # =========================================================
        # PASO 1: Recuperar datos del usuario de la BD
        # =========================================================
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('SELECT salt, password_hash FROM users WHERE username = ?', (username,))
        row = c.fetchone()
        conn.close()
        
        # Si el usuario no existe
        if not row:
            log_failed_authentication(username, "Usuario no encontrado")
            flash('Usuario o contraseña incorrectos', 'error')
            return render_template('login.html')
        
        # =========================================================
        # PASO 2: Verificar contraseña con SHA256 + salt
        # =========================================================
        salt_hex, hash_almacenado = row
        salt = binascii.unhexlify(salt_hex)
        
        # Calcular hash del intento: SHA256(password + salt)
        hash_intento_bytes = hashlib.sha256(password.encode('utf-8') + salt).digest()
        hash_intento = binascii.hexlify(hash_intento_bytes).decode()
        
        # Verificar que los hashes coincidan
        if hash_intento != hash_almacenado:
            log_failed_authentication(username, "Contraseña incorrecta")
            flash('Usuario o contraseña incorrectos', 'error')
            return render_template('login.html')
        
        # =========================================================
        # PASO 3: Generar HMAC para autenticar el mensaje
        # =========================================================
        ts = datetime.utcnow().isoformat() + "Z"
        mensaje_autenticacion = f"{username}|{ts}"
        hmac_generado = sign_message(mensaje_autenticacion.encode('utf-8'))
        
        # =========================================================
        # PASO 4: Validar HMAC si fue proporcionado manualmente
        # =========================================================
        if hmac_manual:
            hmac_valido = verify_message(
                mensaje_autenticacion.encode('utf-8'), 
                hmac_manual
            )
            
            # Registrar validación de HMAC en consola
            print("\n" + "="*60)
            print("VALIDACIÓN DE HMAC")
            print("="*60)
            print(f"Usuario:              {username}")
            print(f"Mensaje:              {mensaje_autenticacion}")
            print(f"HMAC proporcionado:   {hmac_manual}")
            print(f"HMAC correcto:        {hmac_generado}")
            print(f"Resultado:            {'VÁLIDO ✓' if hmac_valido else 'INVÁLIDO ✗'}")
            print("="*60 + "\n")
            
            flash(f'Usuario o contraseña incorrectos', 'error')
            return redirect('/login')
        
        # =========================================================
        # PASO 5: Autenticación exitosa
        # =========================================================
        log_successful_authentication(username, mensaje_autenticacion, hmac_generado)
        flash(f'¡Bienvenido {username}! Autenticación exitosa', 'success')
        
        return redirect('/login')
    
    return render_template('login.html')


@app.route('/verify', methods=['GET', 'POST'])
def verify_route():
    """
    Página para verificar manualmente un HMAC.
    Permite validar que un HMAC es correcto para un mensaje dado.
    
    GET: Muestra formulario de verificación con ejemplo por defecto
    POST: Valida el HMAC proporcionado
    """
    verification = None
    # Mensaje de ejemplo por defecto: alice|timestamp
    default_msg = 'alice|' + datetime.utcnow().isoformat() + 'Z'
    
    if request.method == 'POST':
        msg = request.form['message'].encode('utf-8')
        hmac_hex = request.form['hmac_hex']
        valid = verify_message(msg, hmac_hex)
        verification = {
            'valid': valid, 
            'message': msg.decode(), 
            'hmac': hmac_hex
        }
    
    return render_template(
        'verify.html', 
        verification=verification, 
        default_msg=default_msg
    )


@app.route('/db')
def db_route():
    """
    Página que lista todos los usuarios registrados en la BD.
    Muestra: ID, nombre de usuario, hash, salt y fecha de creación.
    
    ADVERTENCIA: En producción, esta ruta debería ser protegida.
    """
    rows = list_users()
    return render_template('db.html', rows=rows)


# ===============================================================
# INICIALIZACIÓN DE LA APLICACIÓN
# ===============================================================

if __name__ == '__main__':
    # Crear BD y usuarios de prueba si no existen
    if not os.path.exists(DB_PATH):
        print("Creando base de datos con 10 usuarios de prueba...")
        init_db(populate=True)
    
    # Iniciar servidor Flask
    print("\n" + "="*60)
    print("SERVIDOR INICIADO")
    print("="*60)
    print("Accede a: http://localhost:5000")
    print("="*60 + "\n")
    app.run(debug=True)