import os
import sqlite3
import uuid

from pathlib import Path

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, abort, send_file, g
)

from flask_login import (
    LoginManager, UserMixin, login_user,
    login_required, logout_user, current_user
)

from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.utils import secure_filename

from dotenv import load_dotenv
from config import Config


# CONFIGURACIÓN

load_dotenv()

app = Flask(__name__)
app.config.from_object(Config)

Path(app.config["DATABASE"]).parent.mkdir(
    parents=True, exist_ok=True
)

Path(app.config["UPLOAD_FOLDER"]).mkdir(
    parents=True, exist_ok=True
)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Inicia sesión para continuar."

csrf = CSRFProtect(app)


# BASE DE DATOS

def get_db():

    if "db" not in g:

        g.db = sqlite3.connect(
            app.config["DATABASE"]
        )

        g.db.row_factory = sqlite3.Row

        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


@app.teardown_appcontext
def close_db(error=None):

    db = g.pop("db", None)

    if db is not None:
        db.close()


def init_db():

    db = get_db()

    db.executescript("""

        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL,
            correo TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL

        );

        CREATE TABLE IF NOT EXISTS students (

            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            nombre TEXT NOT NULL,
            apellido TEXT NOT NULL,
            cedula TEXT NOT NULL,
            correo TEXT NOT NULL,
            carrera TEXT NOT NULL,
            semestre INTEGER NOT NULL,
            archivo TEXT,
            archivo_nombre TEXT,

            FOREIGN KEY(user_id)
                REFERENCES users(id)
                ON DELETE CASCADE

        );

    """)

    db.commit()


# MODELO DE USUARIO

class User(UserMixin):

    def __init__(self, id, nombre, correo):

        self.id = id
        self.nombre = nombre
        self.correo = correo


@login_manager.user_loader
def load_user(user_id):

    db = get_db()

    user = db.execute(
        "SELECT * FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    if user:

        return User(
            user["id"],
            user["nombre"],
            user["correo"]
        )

    return None


# VALIDACIÓN DE ARCHIVOS

def allowed_file(filename):

    if not filename or "." not in filename:
        return False

    extension = filename.rsplit(".", 1)[1].lower()

    return extension in app.config["ALLOWED_EXTENSIONS"]


def save_file(file):

    if not file or not file.filename:
        return None, None

    if not allowed_file(file.filename):
        raise ValueError(
            "Formato no permitido. Usa JPG, JPEG, PNG o PDF."
        )

    original_name = secure_filename(file.filename)

    if not original_name:
        raise ValueError("Nombre de archivo inválido.")

    extension = original_name.rsplit(".", 1)[1].lower()

    expected_mimes = {
        "jpg": "image/jpeg",
        "jpeg": "image/jpeg",
        "png": "image/png",
        "pdf": "application/pdf"
    }

    if file.mimetype != expected_mimes[extension]:
        raise ValueError("El tipo de archivo no coincide.")

    filename = f"{uuid.uuid4().hex}.{extension}"

    destination = (
        Path(app.config["UPLOAD_FOLDER"]) / filename
    )

    file.save(destination)

    return filename, original_name


def delete_file(filename):

    if not filename:
        return

    path = (
        Path(app.config["UPLOAD_FOLDER"]) / filename
    ).resolve()

    upload_folder = Path(
        app.config["UPLOAD_FOLDER"]
    ).resolve()

    if path.parent == upload_folder and path.is_file():
        path.unlink()


# PÁGINA PRINCIPAL

@app.route("/")
def index():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# REGISTRO

@app.route("/registro", methods=["GET", "POST"])
def register():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        nombre = request.form.get(
            "nombre", ""
        ).strip()

        correo = request.form.get(
            "correo", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not nombre or not correo or not password:

            flash("Completa todos los campos.", "danger")

        elif len(password) < 8:

            flash(
                "La contraseña debe tener al menos 8 caracteres.",
                "danger"
            )

        elif password != confirm_password:

            flash(
                "Las contraseñas no coinciden.",
                "danger"
            )

        else:

            db = get_db()

            try:

                db.execute("""
                    INSERT INTO users
                    (nombre, correo, password)
                    VALUES (?, ?, ?)
                """, (
                    nombre,
                    correo,
                    generate_password_hash(password)
                ))

                db.commit()

                flash(
                    "Cuenta creada correctamente. Ya puedes iniciar sesión.",
                    "success"
                )

                return redirect(url_for("login"))

            except sqlite3.IntegrityError:

                flash(
                    "Este correo ya está registrado.",
                    "danger"
                )

    return render_template("register.html")


# INICIO DE SESIÓN

@app.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        correo = request.form.get(
            "correo", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        db = get_db()

        user = db.execute(
            "SELECT * FROM users WHERE correo = ?",
            (correo,)
        ).fetchone()

        if user and check_password_hash(
            user["password"], password
        ):

            login_user(
                User(
                    user["id"],
                    user["nombre"],
                    user["correo"]
                )
            )

            return redirect(url_for("dashboard"))

        flash(
            "Correo o contraseña incorrectos.",
            "danger"
        )

    return render_template("login.html")


# CERRAR SESIÓN

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    logout_user()

    flash(
        "Sesión cerrada correctamente.",
        "success"
    )

    return redirect(url_for("login"))


# PANEL PRINCIPAL

@app.route("/dashboard")
@login_required
def dashboard():

    db = get_db()

    busqueda = request.args.get(
        "buscar", ""
    ).strip()

    if busqueda:

        patron = f"%{busqueda}%"

        estudiantes = db.execute("""
            SELECT * FROM students
            WHERE user_id = ?
            AND (
                nombre LIKE ?
                OR apellido LIKE ?
                OR cedula LIKE ?
                OR correo LIKE ?
            )
            ORDER BY id DESC
        """, (
            current_user.id,
            patron,
            patron,
            patron,
            patron
        )).fetchall()

    else:

        estudiantes = db.execute("""
            SELECT * FROM students
            WHERE user_id = ?
            ORDER BY id DESC
        """, (current_user.id,)).fetchall()

    total = db.execute("""
        SELECT COUNT(*) AS cantidad
        FROM students
        WHERE user_id = ?
    """, (current_user.id,)).fetchone()["cantidad"]

    return render_template(
        "dashboard.html",
        estudiantes=estudiantes,
        total=total,
        buscar=busqueda
    )


# CREAR ESTUDIANTE

@app.route(
    "/estudiantes/nuevo",
    methods=["GET", "POST"]
)
@login_required
def student_create():

    if request.method == "POST":

        nombre = request.form.get("nombre", "").strip()
        apellido = request.form.get("apellido", "").strip()
        cedula = request.form.get("cedula", "").strip()
        correo = request.form.get("correo", "").strip().lower()
        carrera = request.form.get("carrera", "").strip()
        semestre = request.form.get("semestre", "").strip()

        campos = [
            nombre, apellido, cedula,
            correo, carrera, semestre
        ]

        if not all(campos):

            flash("Todos los campos son obligatorios.", "danger")

            return render_template(
                "student_form.html",
                estudiante=None
            )

        try:

            semestre_numero = int(semestre)

            if not 1 <= semestre_numero <= 20:
                raise ValueError

        except ValueError:

            flash(
                "El semestre debe estar entre 1 y 20.",
                "danger"
            )

            return render_template(
                "student_form.html",
                estudiante=None
            )

        filename = None
        original_name = None

        try:

            archivo = request.files.get("archivo")

            if archivo and archivo.filename:

                filename, original_name = save_file(archivo)

            db = get_db()

            db.execute("""
                INSERT INTO students (
                    user_id, nombre, apellido,
                    cedula, correo, carrera,
                    semestre, archivo, archivo_nombre
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                current_user.id,
                nombre,
                apellido,
                cedula,
                correo,
                carrera,
                semestre_numero,
                filename,
                original_name
            ))

            db.commit()

            flash(
                "Estudiante registrado correctamente.",
                "success"
            )

            return redirect(url_for("dashboard"))

        except ValueError as error:

            if filename:
                delete_file(filename)

            flash(str(error), "danger")

    return render_template(
        "student_form.html",
        estudiante=None
    )


# CONSULTAR ESTUDIANTE

@app.route("/estudiantes/<int:id>")
@login_required
def student_detail(id):

    db = get_db()

    estudiante = db.execute("""
        SELECT * FROM students
        WHERE id = ? AND user_id = ?
    """, (id, current_user.id)).fetchone()

    if not estudiante:
        abort(404)

    return render_template(
        "student_detail.html",
        estudiante=estudiante
    )


# EDITAR ESTUDIANTE

@app.route(
    "/estudiantes/editar/<int:id>",
    methods=["GET", "POST"]
)
@login_required
def student_edit(id):

    db = get_db()

    estudiante = db.execute("""
        SELECT * FROM students
        WHERE id = ? AND user_id = ?
    """, (id, current_user.id)).fetchone()

    if not estudiante:
        abort(404)

    if request.method == "POST":

        nombre = request.form.get("nombre", "").strip()
        apellido = request.form.get("apellido", "").strip()
        cedula = request.form.get("cedula", "").strip()
        correo = request.form.get("correo", "").strip().lower()
        carrera = request.form.get("carrera", "").strip()
        semestre = request.form.get("semestre", "").strip()

        if not all([
            nombre, apellido, cedula,
            correo, carrera, semestre
        ]):

            flash("Completa todos los campos.", "danger")

            return render_template(
                "student_form.html",
                estudiante=estudiante
            )

        try:

            semestre_numero = int(semestre)

            if not 1 <= semestre_numero <= 20:
                raise ValueError

        except ValueError:

            flash(
                "El semestre debe estar entre 1 y 20.",
                "danger"
            )

            return render_template(
                "student_form.html",
                estudiante=estudiante
            )

        nuevo_archivo = None
        nuevo_nombre = None

        try:

            archivo = request.files.get("archivo")

            if archivo and archivo.filename:

                nuevo_archivo, nuevo_nombre = save_file(archivo)

            filename = (
                nuevo_archivo
                if nuevo_archivo
                else estudiante["archivo"]
            )

            original_name = (
                nuevo_nombre
                if nuevo_nombre
                else estudiante["archivo_nombre"]
            )

            db.execute("""
                UPDATE students
                SET nombre = ?,
                    apellido = ?,
                    cedula = ?,
                    correo = ?,
                    carrera = ?,
                    semestre = ?,
                    archivo = ?,
                    archivo_nombre = ?
                WHERE id = ? AND user_id = ?
            """, (
                nombre,
                apellido,
                cedula,
                correo,
                carrera,
                semestre_numero,
                filename,
                original_name,
                id,
                current_user.id
            ))

            db.commit()

            if nuevo_archivo and estudiante["archivo"]:
                delete_file(estudiante["archivo"])

            flash(
                "Información actualizada correctamente.",
                "success"
            )

            return redirect(
                url_for("student_detail", id=id)
            )

        except ValueError as error:

            if nuevo_archivo:
                delete_file(nuevo_archivo)

            flash(str(error), "danger")

    return render_template(
        "student_form.html",
        estudiante=estudiante
    )


# ELIMINAR ESTUDIANTE

@app.route(
    "/estudiantes/eliminar/<int:id>",
    methods=["GET", "POST"]
)
@login_required
def student_delete(id):

    db = get_db()

    estudiante = db.execute("""
        SELECT * FROM students
        WHERE id = ? AND user_id = ?
    """, (id, current_user.id)).fetchone()

    if not estudiante:
        abort(404)

    if request.method == "POST":

        db.execute("""
            DELETE FROM students
            WHERE id = ? AND user_id = ?
        """, (id, current_user.id))

        db.commit()

        if estudiante["archivo"]:
            delete_file(estudiante["archivo"])

        flash(
            "Estudiante eliminado correctamente.",
            "success"
        )

        return redirect(url_for("dashboard"))

    return render_template(
        "student_delete.html",
        estudiante=estudiante
    )


# VISUALIZAR Y DESCARGAR ARCHIVOS

@app.route("/estudiantes/archivo/<int:id>")
@login_required
def student_file(id):

    db = get_db()

    estudiante = db.execute("""
        SELECT * FROM students
        WHERE id = ? AND user_id = ?
    """, (id, current_user.id)).fetchone()

    if not estudiante or not estudiante["archivo"]:
        abort(404)

    filename = estudiante["archivo"]

    path = (
        Path(app.config["UPLOAD_FOLDER"]) / filename
    ).resolve()

    upload_folder = Path(
        app.config["UPLOAD_FOLDER"]
    ).resolve()

    if path.parent != upload_folder or not path.is_file():
        abort(404)

    extension = path.suffix.lower()

    mime_types = {
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".png": "image/png",
        ".pdf": "application/pdf"
    }

    mime = mime_types.get(extension)

    if not mime:
        abort(404)

    descargar = request.args.get("download") == "1"

    return send_file(
        path,
        mimetype=mime,
        as_attachment=descargar,
        download_name=estudiante["archivo_nombre"]
    )


# MANEJO DE ERRORES

@app.errorhandler(404)
def not_found(error):

    return render_template(
        "base.html",
        error_404=True
    ), 404


@app.errorhandler(413)
def file_too_large(error):

    flash(
        "El archivo supera el límite de 5 MB.",
        "danger"
    )

    return redirect(
        request.referrer or url_for("dashboard")
    )


# INICIALIZAR BASE DE DATOS

with app.app_context():
    init_db()


# EJECUTAR APLICACIÓN

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=os.environ.get("FLASK_DEBUG") == "1"
    )
