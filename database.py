import sqlite3

conn = sqlite3.connect("app.db")
cursor = conn.cursor()

# Tabla usuarios
cursor.execute("""
CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT,
    correo TEXT
)
""")

# Tabla operaciones
cursor.execute("""
CREATE TABLE IF NOT EXISTS operaciones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    numero1 REAL,
    numero2 REAL,
    resultado REAL
)
""")

conn.commit()
conn.close()

print("Base creada")

