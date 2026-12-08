import os
import re
import sqlite3
import uuid
from datetime import datetime
from functools import wraps
from pathlib import Path
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "geoalert.db"
UPLOAD_FOLDER = BASE_DIR / "static" / "uploads"

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 МБ

OPERATOR_INVITE_CODE = os.environ.get("GEOALERT_OPERATOR_CODE", "OP2026")
DEFAULT_OPERATOR_USER = os.environ.get("GEOALERT_OPERATOR_USER", "operator")
DEFAULT_OPERATOR_PASS = os.environ.get("GEOALERT_OPERATOR_PASS", "Operator123!")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,40}$")

LOCATIONS = [
    "Алматы — Бостандыкский р-н",
    "Алматы — Алмалинский р-н",
    "Алматы — Ауэзовский р-н",
    "Алматы — Медеуский р-н",
    "Алматы — Турксибский р-н",
    "Алматы — Наурызбайский р-н",
    "Алматы — Алатауский р-н",
    "Алматы — Жетысуский р-н",
    "Астана",
    "Шымкент",
    "Караганда",
    "Актобе",
    "Другой город / район",
]

app = Flask(__name__)
app.secret_key = os.environ.get("GEOALERT_SECRET_KEY", "geoalert-v3-dev-secret-key")
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
    with get_db_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                location TEXT NOT NULL,
                full_name_age TEXT NOT NULL,
                clothing TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                photo_filename TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                found_at TEXT
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sightings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (alert_id) REFERENCES alerts (id) ON DELETE CASCADE
            );
            """
        )

        existing_op = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
            (DEFAULT_OPERATOR_USER,),
        ).fetchone()
        if existing_op is None:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, created_at)
                VALUES (?, ?, 'operator', ?);
                """,
                (
                    DEFAULT_OPERATOR_USER,
                    generate_password_hash(DEFAULT_OPERATOR_PASS),
                    datetime.now().strftime("%d.%m.%Y %H:%M"),
                ),
            )

        conn.commit()


@app.before_request
def load_current_user() -> None:
    g.user = None
    user_id = session.get("user_id")
    if not user_id:
        return

    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if row:
        g.user = dict(row)
    else:
        session.clear()


def login_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            flash("Войдите в аккаунт или зарегистрируйтесь, чтобы выполнить это действие.", "error")
            return redirect(url_for("index"))
        return view_func(*args, **kwargs)

    return wrapped_view


def operator_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            flash("Войдите в аккаунт оператора.", "error")
            return redirect(url_for("index"))
        if g.user.get("role") != "operator":
            flash("Доступ запрещён: это действие доступно только оператору.", "error")
            return redirect(url_for("index"))
        return view_func(*args, **kwargs)

    return wrapped_view


def allowed_file(filename: str) -> bool:
    if not filename or "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def remove_photo_safely(photo_filename: str | None) -> None:
    if not photo_filename:
        return
    safe_name = Path(photo_filename).name
    file_path = UPLOAD_FOLDER / safe_name
    try:
        if file_path.is_file() and file_path.parent == UPLOAD_FOLDER:
            file_path.unlink()
    except OSError:
        pass


def parse_positive_int(raw_id: str) -> int | None:
    if not raw_id or not raw_id.isdigit():
        return None
    val = int(raw_id)
    return val if val > 0 else None


def redirect_back(filter_location: str = "ALL", search_query: str = ""):
    loc = filter_location if (filter_location == "ALL" or filter_location in LOCATIONS) else "ALL"
    q = (search_query or "").strip()[:100]
    if q:
        return redirect(url_for("index", location=loc, q=q))
    return redirect(url_for("index", location=loc))


@app.errorhandler(RequestEntityTooLarge)
def handle_large_file(_error):
    flash("Файл слишком большой. Максимальный размер фото — 5 МБ.", "error")
    return redirect(url_for("index"))


@app.errorhandler(404)
def handle_not_found(_error):
    flash("Запрашиваемая запись не найдена.", "error")
    return redirect(url_for("index"))


@app.route("/register", methods=["POST"])
def register():
    username = (request.form.get("reg_username") or "").strip()
    password = request.form.get("reg_password") or ""
    password_confirm = request.form.get("reg_password_confirm") or ""
    requested_role = (request.form.get("reg_role") or "user").strip()
    operator_code = (request.form.get("reg_operator_code") or "").strip()
    filter_location = (request.form.get("filter_location") or "ALL").strip()
    search_query = (request.form.get("q") or "").strip()

    if not USERNAME_RE.match(username):
        flash(
            "Логин: от 3 до 40 символов, только латинские буквы, цифры, '_' или '-'.",
            "error",
        )
        return redirect_back(filter_location, search_query)

    if len(password) < 6 or len(password) > 128:
        flash("Пароль должен содержать от 6 до 128 символов.", "error")
        return redirect_back(filter_location, search_query)

    if password != password_confirm:
        flash("Пароли не совпадают.", "error")
        return redirect_back(filter_location, search_query)

    if requested_role not in {"user", "operator"}:
        requested_role = "user"

    assigned_role = "user"
    if requested_role == "operator":
        if operator_code != OPERATOR_INVITE_CODE:
            flash("Неверный код доступа оператора. Регистрация оператора отклонена.", "error")
            return redirect_back(filter_location, search_query)
        assigned_role = "operator"

    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
    password_hash = generate_password_hash(password)

    try:
        with get_db_connection() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
                (username,),
            ).fetchone()
            if existing is not None:
                flash("Пользователь с таким логином уже существует.", "error")
                return redirect_back(filter_location, search_query)

            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, created_at)
                VALUES (?, ?, ?, ?);
                """,
                (username, password_hash, assigned_role, now_str),
            )
            conn.commit()
            user = conn.execute(
                "SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
                (username,),
            ).fetchone()
    except sqlite3.IntegrityError:
        flash("Пользователь с таким логином уже существует.", "error")
        return redirect_back(filter_location, search_query)
    except sqlite3.Error:
        flash("Ошибка базы данных при регистрации.", "error")
        return redirect_back(filter_location, search_query)

    session.clear()
    session["user_id"] = user["id"]
    role_text = "Оператор" if assigned_role == "operator" else "Пользователь"
    flash(f"Аккаунт «{username}» зарегистрирован ({role_text}). Вход выполнен.", "success")
    return redirect_back(filter_location, search_query)


@app.route("/login", methods=["POST"])
def login():
    username = (request.form.get("login_username") or "").strip()
    password = request.form.get("login_password") or ""
    role_mode = (request.form.get("role_mode") or "user").strip()
    filter_location = (request.form.get("filter_location") or "ALL").strip()
    search_query = (request.form.get("q") or "").strip()

    if role_mode not in {"user", "operator"}:
        role_mode = "user"

    if not username or not password:
        flash("Введите логин и пароль.", "error")
        return redirect_back(filter_location, search_query)

    with get_db_connection() as conn:
        user = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE LOWER(username) = LOWER(?)",
            (username,),
        ).fetchone()

    if user is None or not check_password_hash(user["password_hash"], password):
        flash("Неверный логин или пароль.", "error")
        return redirect_back(filter_location, search_query)

    if role_mode == "operator" and user["role"] != "operator":
        flash("У этого аккаунта нет прав оператора.", "error")
        return redirect_back(filter_location, search_query)

    session.clear()
    session["user_id"] = user["id"]
    role_label = "Оператор" if user["role"] == "operator" else "Пользователь"
    flash(f"Вход выполнен: {user['username']} ({role_label}).", "success")
    return redirect_back(filter_location, search_query)


@app.route("/logout", methods=["POST"])
def logout():
    filter_location = (request.form.get("filter_location") or "ALL").strip()
    search_query = (request.form.get("q") or "").strip()
    session.clear()
    flash("Вы вышли из аккаунта.", "info")
    return redirect_back(filter_location, search_query)


@app.route("/", methods=["GET"])
def index():
    selected_location = (request.args.get("location") or "ALL").strip()
    search_query = (request.args.get("q") or "").strip()[:100]

    if selected_location != "ALL" and selected_location not in LOCATIONS:
        selected_location = "ALL"

    query_sql = "SELECT * FROM alerts WHERE 1=1"
    params: list[str] = []

    if selected_location != "ALL":
        query_sql += " AND location = ?"
        params.append(selected_location)

    if search_query:
        query_sql += " AND (full_name_age LIKE ? OR clothing LIKE ? OR last_seen LIKE ?)"
        like_pattern = f"%{search_query}%"
        params.extend([like_pattern, like_pattern, like_pattern])

    query_sql += " ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, id DESC"

    with get_db_connection() as conn:
        alerts_rows = conn.execute(query_sql, params).fetchall()
        sightings_rows = conn.execute(
            "SELECT * FROM sightings ORDER BY id ASC"
        ).fetchall()

    sightings_by_alert: dict[int, list[dict]] = {}
    for s in sightings_rows:
        sightings_by_alert.setdefault(s["alert_id"], []).append(dict(s))

    alerts_data = []
    for row in alerts_rows:
        item = dict(row)
        item["sightings"] = sightings_by_alert.get(row["id"], [])
        alerts_data.append(item)

    return render_template(
        "index.html",
        locations=LOCATIONS,
        selected_location=selected_location,
        search_query=search_query,
        alerts=alerts_data,
        current_user=g.user,
    )


@app.route("/alerts", methods=["POST"])
@login_required
def create_alert():
    location = (request.form.get("location") or "").strip()
    full_name_age = " ".join((request.form.get("full_name_age") or "").split())
    clothing = " ".join((request.form.get("clothing") or "").split())
    last_seen = " ".join((request.form.get("last_seen") or "").split())
    filter_location = (request.form.get("filter_location") or "ALL").strip()
    search_query = (request.form.get("q") or "").strip()

    if location not in LOCATIONS:
        flash("Выберите корректный город или район из списка.", "error")
        return redirect_back(filter_location, search_query)

    if not full_name_age or len(full_name_age) < 2 or len(full_name_age) > 120:
        flash("Укажите имя и возраст (от 2 до 120 символов).", "error")
        return redirect_back(filter_location, search_query)

    if not clothing or len(clothing) < 3 or len(clothing) > 300:
        flash("Опишите одежду и приметы (от 3 до 300 символов).", "error")
        return redirect_back(filter_location, search_query)

    if not last_seen or len(last_seen) < 3 or len(last_seen) > 250:
        flash("Укажите, где и когда видели последний раз (от 3 до 250 символов).", "error")
        return redirect_back(filter_location, search_query)

    photo_filename: str | None = None
    file = request.files.get("photo")

    if file and file.filename:
        if not allowed_file(file.filename):
            flash("Допустимы только изображения форматов PNG, JPG, JPEG или WEBP.", "error")
            return redirect_back(filter_location, search_query)

        safe_original = secure_filename(file.filename)
        ext = safe_original.rsplit(".", 1)[1].lower() if "." in safe_original else "jpg"
        unique_name = f"{uuid.uuid4().hex}.{ext}"
        destination = UPLOAD_FOLDER / unique_name

        try:
            file.save(str(destination))
            if destination.stat().st_size == 0:
                remove_photo_safely(unique_name)
                flash("Загруженный файл пустой.", "error")
                return redirect_back(filter_location, search_query)
            photo_filename = unique_name
        except OSError:
            remove_photo_safely(unique_name)
            flash("Не удалось сохранить фотографию на сервере.", "error")
            return redirect_back(filter_location, search_query)

    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")

    try:
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO alerts (
                    location, full_name_age, clothing, last_seen,
                    photo_filename, status, created_at, found_at
                ) VALUES (?, ?, ?, ?, ?, 'active', ?, NULL);
                """,
                (location, full_name_age, clothing, last_seen, photo_filename, now_str),
            )
            conn.commit()
    except sqlite3.Error:
        remove_photo_safely(photo_filename)
        flash("Ошибка базы данных при сохранении ориентировки.", "error")
        return redirect_back(filter_location, search_query)

    flash("Ориентировка опубликована и добавлена в ленту.", "success")
    return redirect_back(filter_location, search_query)


@app.route("/alerts/<raw_id>/sightings", methods=["POST"])
@login_required
def add_sighting(raw_id: str):
    alert_id = parse_positive_int(raw_id)
    filter_location = (request.form.get("filter_location") or "ALL").strip()
    search_query = (request.form.get("q") or "").strip()
    note = " ".join((request.form.get("note") or "").split())

    if alert_id is None:
        flash("Некорректный идентификатор ориентировки.", "error")
        return redirect_back(filter_location, search_query)

    if not note or len(note) < 2 or len(note) > 300:
        flash("Введите сообщение о свидетельстве (от 2 до 300 символов).", "error")
        return redirect_back(filter_location, search_query)

    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")

    try:
        with get_db_connection() as conn:
            alert = conn.execute(
                "SELECT id, status FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if alert is None:
                flash("Ориентировка не найдена.", "error")
                return redirect_back(filter_location, search_query)

            if alert["status"] != "active":
                flash("Поиск по этой ориентировке уже закрыт — новые отклики не добавляются.", "error")
                return redirect_back(filter_location, search_query)

            conn.execute(
                "INSERT INTO sightings (alert_id, note, created_at) VALUES (?, ?, ?);",
                (alert_id, note, now_str),
            )
            conn.commit()
    except sqlite3.Error:
        flash("Ошибка базы данных при сохранении отклика.", "error")
        return redirect_back(filter_location, search_query)

    flash("Отклик «Я видел(а)» добавлен к ориентировке.", "success")
    return redirect_back(filter_location, search_query)


@app.route("/alerts/<raw_id>/found", methods=["POST"])
@operator_required
def mark_found(raw_id: str):
    alert_id = parse_positive_int(raw_id)
    filter_location = (request.form.get("filter_location") or "ALL").strip()
    search_query = (request.form.get("q") or "").strip()

    if alert_id is None:
        flash("Некорректный идентификатор ориентировки.", "error")
        return redirect_back(filter_location, search_query)

    now_str = datetime.now().strftime("%d.%m.%Y %H:%M")

    try:
        with get_db_connection() as conn:
            alert = conn.execute(
                "SELECT id, status FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if alert is None:
                flash("Ориентировка не найдена.", "error")
                return redirect_back(filter_location, search_query)

            if alert["status"] == "found":
                flash("Эта ориентировка уже отмечена как «Найден».", "info")
                return redirect_back(filter_location, search_query)

            conn.execute(
                "UPDATE alerts SET status = 'found', found_at = ? WHERE id = ?;",
                (now_str, alert_id),
            )
            conn.commit()
    except sqlite3.Error:
        flash("Ошибка базы данных при обновлении статуса.", "error")
        return redirect_back(filter_location, search_query)

    flash("Статус обновлён: поиск закрыт («Найден»).", "success")
    return redirect_back(filter_location, search_query)


@app.route("/alerts/<raw_id>/delete", methods=["POST"])
@operator_required
def delete_alert(raw_id: str):
    alert_id = parse_positive_int(raw_id)
    filter_location = (request.form.get("filter_location") or "ALL").strip()
    search_query = (request.form.get("q") or "").strip()

    if alert_id is None:
        flash("Некорректный идентификатор ориентировки.", "error")
        return redirect_back(filter_location, search_query)

    try:
        with get_db_connection() as conn:
            alert = conn.execute(
                "SELECT id, photo_filename FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if alert is None:
                flash("Ориентировка не найдена.", "error")
                return redirect_back(filter_location, search_query)

            photo_name = alert["photo_filename"]
            conn.execute("DELETE FROM alerts WHERE id = ?;", (alert_id,))
            conn.commit()
    except sqlite3.Error:
        flash("Ошибка базы данных при удалении ориентировки.", "error")
        return redirect_back(filter_location, search_query)

    remove_photo_safely(photo_name)
    flash("Ориентировка и связанные данные удалены.", "success")
    return redirect_back(filter_location, search_query)


init_db()

if __name__ == "__main__":
    host = "127.0.0.1"
    port = 5000
    site_url = f"http://{host}:{port}"

    if os.environ.get("WERKZEUG_RUN_MAIN") == "true" or not app.debug:
        print("=" * 56)
        print(f"GEOALERT v3 ЗАПУЩЕН")
        print(f"Адрес сайта: {site_url}")
        print(f"Оператор по умолчанию: {DEFAULT_OPERATOR_USER} / {DEFAULT_OPERATOR_PASS}")
        print(f"Код регистрации оператора: {OPERATOR_INVITE_CODE}")
        print("=" * 56, flush=True)

    app.run(host=host, port=port, debug=True)