import os
import re
import sqlite3
from functools import wraps
from flask import Flask, render_template, request, redirect, jsonify, Response, session, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# ================================
# CONFIG SEGURA (Crypto Failures)
# ================================
# NUNCA hardcodees secret_key en producción
app.secret_key = os.environ.get("SECRET_KEY", "DEV_ONLY_CAMBIAR_EN_PROD")

# Cookies de sesión más seguras
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.environ.get("FLASK_ENV") == "production"),
)

DB_PATH = os.environ.get("DB_PATH", "app.db")


# ================================
# HELPERS BD
# ================================
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS usuarios (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      usuario TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      rol TEXT NOT NULL DEFAULT 'user'
    )
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS registros (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      usuario_id INTEGER NOT NULL,
      nombre TEXT NOT NULL,
      cantidad INTEGER NOT NULL,
      creado_en TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY(usuario_id) REFERENCES usuarios(id)
    )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_registros_usuario_id ON registros(usuario_id)")
    conn.commit()
    conn.close()


# ================================
# HEADERS BÁSICOS (Insecure Design)
# ================================
@app.after_request
def set_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    # CSP simple (evita inyecciones de scripts básicos)
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
    return resp


# ================================
# CSRF SIMPLE (Insecure Design)
# ================================
def csrf_token():
    tok = session.get("csrf_token")
    if not tok:
        tok = os.urandom(24).hex()
        session["csrf_token"] = tok
    return tok


def require_csrf():
    token_form = request.form.get("csrf_token", "")
    token_sess = session.get("csrf_token", "")
    if not token_form or token_form != token_sess:
        abort(400, "CSRF inválido")


@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token()}


# ================================
# AUTENTICACIÓN / AUTORIZACIÓN (Broken Access Control)
# ================================
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "usuario_id" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return wrapper


def current_user_id() -> int:
    return int(session["usuario_id"])


def validate_username(u: str) -> bool:
    # 3-20 chars, letras/números/._-
    return bool(re.fullmatch(r"[A-Za-z0-9._-]{3,20}", u or ""))


def validate_password(p: str) -> bool:
    # mínimo 8, con letras y números
    if not p or len(p) < 8:
        return False
    has_letter = any(c.isalpha() for c in p)
    has_digit = any(c.isdigit() for c in p)
    return has_letter and has_digit


# ================================
# RUTAS AUTH
# ================================
@app.route("/registro", methods=["GET", "POST"])
def registro_usuario():
    if request.method == "POST":
        require_csrf()
        usuario = (request.form.get("usuario") or "").strip()
        password = request.form.get("password") or ""

        if not validate_username(usuario):
            return "Usuario inválido (3-20, letras/números/._-)", 400
        if not validate_password(password):
            return "Contraseña débil (mínimo 8, letras y números)", 400

        password_hash = generate_password_hash(password)  # pbkdf2:sha256 por defecto en werkzeug

        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO usuarios (usuario, password, rol) VALUES (?, ?, ?)",
                (usuario, password_hash, "user"),
            )
            conn.commit()
            conn.close()
        except sqlite3.IntegrityError:
            return "Ese usuario ya existe", 400

        return redirect("/login")

    return render_template("registro.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        require_csrf()
        usuario = (request.form.get("usuario") or "").strip()
        password = request.form.get("password") or ""

        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,))
        user = cur.fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            # Rotación de sesión simple
            session.clear()
            session["usuario_id"] = int(user["id"])
            session["rol"] = user["rol"]
            csrf_token()  # regenera token
            return redirect("/registros")

        return "Credenciales incorrectas", 401

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


# ================================
# REGISTROS (solo del usuario) - Broken Access Control
# ================================
def guardar_registro(usuario_id, nombre, cantidad):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO registros (usuario_id, nombre, cantidad) VALUES (?, ?, ?)",
        (usuario_id, nombre, int(cantidad)),
    )
    conn.commit()
    conn.close()


def obtener_registros(usuario_id):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM registros WHERE usuario_id = ? ORDER BY id DESC", (usuario_id,))
    datos = cur.fetchall()
    conn.close()
    return datos


def eliminar_registro(usuario_id, rid):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM registros WHERE id = ? AND usuario_id = ?", (rid, usuario_id))
    conn.commit()
    conn.close()


def buscar_registros(usuario_id, nombre):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM registros WHERE usuario_id = ? AND nombre LIKE ? ORDER BY id DESC",
        (usuario_id, "%" + nombre + "%"),
    )
    datos = cur.fetchall()
    conn.close()
    return datos


def actualizar_registro(usuario_id, rid, nombre, cantidad):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "UPDATE registros SET nombre = ?, cantidad = ? WHERE id = ? AND usuario_id = ?",
        (nombre, int(cantidad), rid, usuario_id),
    )
    conn.commit()
    conn.close()


# ================================
# RUTAS WEB
# ================================
@app.route("/")
def index():
    return redirect("/registros")


@app.route("/registros", methods=["GET", "POST"])
@login_required
def registros():
    uid = current_user_id()

    if request.method == "POST":
        require_csrf()
        nombre = (request.form.get("nombre") or "").strip()
        cantidad = request.form.get("cantidad") or "0"

        if len(nombre) < 2 or len(nombre) > 60:
            return "Nombre inválido", 400
        if not str(cantidad).isdigit():
            return "Cantidad inválida", 400

        guardar_registro(uid, nombre, cantidad)
        return redirect("/registros")

    datos = obtener_registros(uid)
    return render_template("registros.html", datos=datos)


@app.route("/eliminar/<int:rid>", methods=["POST"])
@login_required
def eliminar(rid):
    require_csrf()
    uid = current_user_id()
    eliminar_registro(uid, rid)
    return redirect("/registros")


@app.route("/buscar", methods=["POST"])
@login_required
def buscar():
    require_csrf()
    uid = current_user_id()
    nombre = (request.form.get("nombre") or "").strip()
    datos = buscar_registros(uid, nombre)
    return render_template("registros.html", datos=datos)


@app.route("/editar/<int:rid>", methods=["GET", "POST"])
@login_required

def editar(rid):
    uid = current_user_id()

    if request.method == "POST":
        require_csrf()
        nombre = (request.form.get("nombre") or "").strip()
        cantidad = request.form.get("cantidad") or "0"
        if len(nombre) < 2 or len(nombre) > 60:
            return "Nombre inválido", 400
        if not str(cantidad).isdigit():
            return "Cantidad inválida", 400
        actualizar_registro(uid, rid, nombre, cantidad)
        return redirect("/registros")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM registros WHERE id = ? AND usuario_id = ?", (rid, uid))
    dato = cur.fetchone()
    conn.close()
    if not dato:
        return "No encontrado", 404

    return render_template("editar.html", dato=dato)


@app.route("/operaciones")
@login_required
def operaciones():
    return render_template("operaciones.html")


@app.route("/api")
@login_required
def api():
    return render_template("api.html")


# ================================
# API JSON (solo del usuario)
# ================================
@app.route("/api/registros")
@login_required
def api_registros():
    uid = current_user_id()
    datos = obtener_registros(uid)
    return jsonify([
        {"id": r["id"], "nombre": r["nombre"], "cantidad": r["cantidad"]}
        for r in datos
    ])


# ================================
# DESCARGAS (solo del usuario)
# ================================
@app.route("/descargar_txt")
@login_required
def descargar_txt():
    uid = current_user_id()
    datos = obtener_registros(uid)

    contenido = "ID\tNombre\tCantidad\n"
    for fila in datos:
        contenido += f"{fila['id']}\t{fila['nombre']}\t{fila['cantidad']}\n"

    return Response(
        contenido,
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment;filename=registros.txt"},
    )


@app.route("/descargar_csv")
@login_required
def descargar_csv():
    uid = current_user_id()
    datos = obtener_registros(uid)

    contenido = "ID,Nombre,Cantidad\n"
    for fila in datos:
        contenido += f"{fila['id']},{fila['nombre']},{fila['cantidad']}\n"

    return Response(
        contenido,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=registros.csv"},
    )


if __name__ == "__main__":
    init_db()
    # En producción: debug=False
    debug = (os.environ.get("FLASK_ENV") != "production")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=debug)
