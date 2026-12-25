"""
Vulnerable Flask App -- ВИПРАВЛЕНА ВЕРСІЯ (варіант 10 РГР).

Ця версія зберігає набір ендпоінтів і функціональну поведінку оригінального
навчального застосунку (we45/Vulnerable-Flask-App), але усуває 5 підтверджених
вразливостей (V1-V5, див. security/evidence/manual_verification.md) та
виконана на підтримуваній платформі (Python 3 + актуальні мажорні версії
залежностей) замість Python 2.7 (EOL).

Підсумок виправлень (детально -- у report/):
  V1 (CWE-89, SQLi)              -> параметризований запит через SQLAlchemy text()
  V2 (CWE-1336/94, SSTI)         -> дані передаються як змінні шаблону
                                     (автоескейпінг Jinja2), а не конкатенуються
                                     у вихідний код шаблону
  V3 (CWE-502, YAML RCE)         -> yaml.safe_load()
  V4 (CWE-347/639, обхід JWT)    -> єдина функція перевірки токена із
                                     обов'язковою перевіркою підпису й терміну дії
  V5 (CWE-798/321, hardcoded key)-> ключ підпису лише зі змінної середовища,
                                     запуск неможливий без його встановлення

Додатково усунуто супутні ризики реєстру: R-07 (werkzeug.security замість MD5
і зберігання паролів у відкритому вигляді), R-09 (uuid4 замість
random.randint для імен файлів), R-10 (ліміт розміру завантаження,
перелік дозволених розширень), R-13 (узагальнені повідомлення про помилки
клієнту, деталі лише в серверному логу), R-15 (прибрано debug-print з
чутливими даними), R-04/R-06 аутентифікація додана на /yaml_hammer.
"""

import datetime
import json
import logging
import os
import uuid

import jwt
import yaml
from docx import Document
from faker import Faker
from flask import Flask, Response, jsonify, render_template, request
from flask_sqlalchemy import SQLAlchemy
from jwt.exceptions import InvalidTokenError
from sqlalchemy import text
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("vulnerable-flask-app-fixed")

app_port = int(os.environ.get("APP_PORT", 5050))

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FILES_DIR = os.path.join(BASE_DIR, "Files")
os.makedirs(FILES_DIR, exist_ok=True)

ALLOWED_DOC_EXTENSIONS = {".docx"}
ALLOWED_YAML_EXTENSIONS = {".yaml", ".yml"}

app = Flask(__name__, template_folder="templates")
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "test.db")
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# --- V5 / R-06: секрети лише зі середовища, без значень за замовчуванням. ---
# Застосунок свідомо відмовляється стартувати без явно заданих секретів,
# щоб неможливо було повторити помилку оригіналу (жорстко закодований ключ
# 'secret' у відкритому репозиторії).
_REQUIRED_ENV = ("SECRET_KEY_HMAC", "FLASK_SECRET_KEY", "SEED_ADMIN_PASSWORD")
_missing = [name for name in _REQUIRED_ENV if not os.environ.get(name)]
if _missing:
    raise RuntimeError(
        "Відсутні обов'язкові змінні середовища: {0}. "
        "Див. fixed/.env.example -- значення секретів НЕ повинні зберігатися "
        "у коді чи репозиторії.".format(", ".join(_missing))
    )

app.config["SECRET_KEY_HMAC"] = os.environ["SECRET_KEY_HMAC"]
app.secret_key = os.environ["FLASK_SECRET_KEY"]
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # R-10: ліміт розміру завантаження (2 МБ)

db = SQLAlchemy(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def __repr__(self):
        return "<User {0}>".format(self.username)


class Customer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(80))
    last_name = db.Column(db.String(80))
    email = db.Column(db.String(80))
    ccn = db.Column(db.String(80), nullable=True)
    username = db.Column(db.String(80))
    password_hash = db.Column(db.String(255))

    def __repr__(self):
        return "<Customer {0} {1}>".format(self.first_name, self.last_name)


def setup_seed_data():
    db.create_all()
    if not User.query.first():
        admin = User(
            username="admin",
            password_hash=generate_password_hash(os.environ["SEED_ADMIN_PASSWORD"]),
        )
        db.session.add(admin)
        db.session.commit()
    if not Customer.query.first():
        fake = Faker()
        for _ in range(5):
            cust = Customer(
                first_name=fake.first_name(),
                last_name=fake.last_name(),
                email=fake.simple_profile(sex=None)["mail"],
                username=fake.simple_profile(sex=None)["username"],
                password_hash=generate_password_hash(uuid.uuid4().hex),
                ccn=fake.credit_card_number(card_type=None),
            )
            db.session.add(cust)
            db.session.commit()


with app.app_context():
    setup_seed_data()


def get_exp_date():
    return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=240)


def issue_jwt(username):
    return jwt.encode(
        {
            "user": username,
            "exp": get_exp_date(),
            "nbf": datetime.datetime.now(datetime.timezone.utc),
            "iss": "we45",
            "iat": datetime.datetime.now(datetime.timezone.utc),
        },
        app.config["SECRET_KEY_HMAC"],
        algorithm="HS256",
    )


def verify_jwt(token):
    """
    V4: ЄДИНА функція перевірки токена для всіх захищених ендпоінтів.
    На відміну від оригіналу, тут немає "небезпечного" дубліката
    (insecure_verify) з verify=False -- підпис і термін дії перевіряються
    завжди, алгоритм закріплено явним переліком (захист від "algorithm
    confusion", CWE-347).
    """
    try:
        decoded = jwt.decode(
            token,
            app.config["SECRET_KEY_HMAC"],
            issuer="we45",
            leeway=10,
            algorithms=["HS256"],
        )
        return decoded
    except InvalidTokenError as e:
        log.info("Відхилено недійсний токен: %s", type(e).__name__)
        return None


def require_auth():
    """Повертає (decoded_claims, None) або (None, error_response)."""
    token = request.headers.get("Authorization")
    if not token:
        return None, (jsonify({"Error": "Not Authenticated!"}), 403)
    claims = verify_jwt(token)
    if claims is None:
        return None, (jsonify({"Error": "Invalid Token"}), 403)
    return claims, None


def render_error(title, message, status=404):
    # V2: повідомлення передається як ЗМІННА шаблону (автоескейпінг Jinja2),
    # а НЕ конкатенується у вихідний текст шаблону перед рендерингом --
    # це і є структурне усунення SSTI, а не просто екранування символів.
    return render_template("error.html", title=title, message=message), status


@app.errorhandler(404)
def pnf(e):
    # R-13: клієнту повертається узагальнене повідомлення; технічні деталі --
    # лише в серверний лог.
    log.info("404 для шляху: %s", request.path)
    return render_error("Сторінку не знайдено", "Запитаний ресурс не існує.", 404)


def has_no_empty_params(rule):
    defaults = rule.defaults if rule.defaults is not None else ()
    arguments = rule.arguments if rule.arguments is not None else ()
    return len(defaults) >= len(arguments)


@app.route("/", methods=["GET"])
def sitemap():
    from flask import url_for

    links = []
    for rule in app.url_map.iter_rules():
        if ("GET" in rule.methods or "POST" in rule.methods) and has_no_empty_params(rule):
            if "static" not in rule.endpoint:
                url = url_for(rule.endpoint, **(rule.defaults or {}))
                links.append((url, rule.endpoint, ",".join(sorted(rule.methods))))
    return render_template("index.html", urls=links)


@app.route("/register/user", methods=["POST"])
def reg_customer():
    """Реєстрація облікового запису типу User (зберігає назву ендпоінта оригіналу)."""
    content = request.json
    if not content or "username" not in content or "password" not in content:
        return jsonify({"Error": "username та password обов'язкові"}), 400
    username = content["username"]
    password = content["password"]
    if User.query.filter_by(username=username).first():
        return jsonify({"Error": "Користувач вже існує"}), 409
    # V-R07: PBKDF2 (werkzeug.security) замість hashlib.md5 без солі.
    new_user = User(username=username, password_hash=generate_password_hash(password))
    db.session.add(new_user)
    db.session.commit()
    return jsonify({"Created": "User: {0} has been created".format(username)}), 200


@app.route("/register/customer", methods=["POST"])
def reg_user():
    """Реєстрація запису Customer (зберігає назву ендпоінта оригіналу)."""
    content = request.json
    required = ("username", "password", "first_name", "last_name", "email", "ccn")
    if not content or any(k not in content for k in required):
        return jsonify({"Error": "Відсутні обов'язкові поля: {0}".format(", ".join(required))}), 400
    cust = Customer(
        first_name=content["first_name"],
        last_name=content["last_name"],
        email=content["email"],
        username=content["username"],
        password_hash=generate_password_hash(content["password"]),
        ccn=content["ccn"],
    )
    db.session.add(cust)
    db.session.commit()
    return jsonify({"Created": "Customer: {0} has been created".format(content["username"])}), 200


@app.route("/login", methods=["POST"])
def login():
    """
    Автентифікація. Повертає JWT у заголовку Authorization за успіху.
    """
    content = request.json
    if not content or "username" not in content or "password" not in content:
        return jsonify({"Error": "Unable to recognize Input"}), 400
    username = content["username"]
    password = content["password"]
    auth_user = User.query.filter_by(username=username).first()
    # V-R07: порівняння пароля через check_password_hash замість збереженого
    # відкритим текстом значення.
    if auth_user and check_password_hash(auth_user.password_hash, password):
        auth_token = issue_jwt(username)
        resp = Response(json.dumps({"Authenticated": True, "User": username}))
        resp.headers["Authorization"] = auth_token
        resp.status_code = 200
        resp.mimetype = "application/json"
        return resp
    # R-13: однакова відповідь незалежно від причини (немає користувача /
    # невірний пароль), щоб не розкривати факт існування облікового запису.
    return jsonify({"Error": "Invalid username or password"}), 401


@app.route("/fetch/customer", methods=["POST"])
def fetch_customer():
    claims, err = require_auth()
    if err:
        return err
    content = request.json
    if not content or "id" not in content:
        return jsonify({"Error": "Invalid Request"}), 400
    customer_record = db.session.get(Customer, content["id"])
    if not customer_record:
        return jsonify({"Error": "No Customer Found"}), 404
    return jsonify(
        {
            "id": customer_record.id,
            "firstname": customer_record.first_name,
            "lastname": customer_record.last_name,
            "email": customer_record.email,
            "cc_num": customer_record.ccn,
            "username": customer_record.username,
        }
    ), 200


@app.route("/get/<int:cust_id>", methods=["GET"])
def get_customer(cust_id):
    """
    V4: тепер використовує ту саму єдину verify_jwt(), що й /fetch/customer
    (функцію insecure_verify() повністю видалено з кодової бази).
    """
    claims, err = require_auth()
    if err:
        return err
    customer_record = db.session.get(Customer, cust_id)
    if not customer_record:
        return jsonify({"Error": "No Customer Found"}), 404
    return jsonify(
        {
            "id": customer_record.id,
            "firstname": customer_record.first_name,
            "lastname": customer_record.last_name,
            "email": customer_record.email,
            "cc_num": customer_record.ccn,
            "username": customer_record.username,
        }
    ), 200


@app.route("/search", methods=["POST"])
def search_customer():
    claims, err = require_auth()
    if err:
        return err
    content = request.json
    if not content or "search" not in content:
        return jsonify({"Error": "Invalid Request"}), 400
    search_term = content["search"]
    try:
        # V1: параметризований запит -- значення передається окремо від
        # тексту SQL через bind-параметр ":search_term", СУБД сама виконує
        # екранування; рядок запиту більше НЕ будується конкатенацією.
        query = text(
            "SELECT first_name, last_name, username FROM customer WHERE username = :search_term"
        )
        result = db.session.execute(query, {"search_term": search_term})
        results = [list(row) for row in result]
        return jsonify(results), 200
    except Exception:
        log.exception("Помилка виконання пошуку")
        # R-13: клієнту -- узагальнене повідомлення, без тексту SQL/винятку.
        return render_error("Помилка запиту", "Не вдалося виконати пошук. Перевірте параметри запиту.", 400)


def _safe_upload_path(filename, allowed_extensions):
    ext = os.path.splitext(filename)[1].lower()
    if ext not in allowed_extensions:
        raise ValueError("Непідтримуване розширення файлу: {0}".format(ext))
    # R-09: криптографічно непередбачуване ім'я файлу замість random.randint(1, 100).
    safe_name = "{0}{1}".format(uuid.uuid4().hex, ext)
    safe_name = secure_filename(safe_name)
    return os.path.join(FILES_DIR, safe_name)


@app.route("/xxe")
def index():
    return render_template("test.html", name="")


@app.route("/xxe_uploader", methods=["GET", "POST"])
def hello():
    """
    Ендпоінт збережено для сумісності функціональності (розбір DOCX).
    XXE (R-08) пом'якшено оновленням lxml (транзитивна залежність
    python-docx) до мажорної версії, у якій resolve_entities більше не
    увімкнено небезпечно за замовчуванням (PYSEC-2026-87), а також лімітом
    розміру файлу (MAX_CONTENT_LENGTH) і суворою перевіркою розширення.
    """
    if request.method != "POST":
        return render_template("test.html", name="")

    if "file" not in request.files:
        return jsonify({"Error": "Файл не надано"}), 400
    f = request.files["file"]
    try:
        file_path = _safe_upload_path(f.filename, ALLOWED_DOC_EXTENSIONS)
    except ValueError as e:
        return jsonify({"Error": str(e)}), 400
    f.save(file_path)

    try:
        document = Document(file_path)
        text_content = "\n".join(p.text for p in document.paragraphs)
    except Exception:
        log.exception("Помилка розбору DOCX")
        return render_error("Помилка обробки файлу", "Не вдалося розібрати завантажений документ.", 400)
    finally:
        os.remove(file_path)  # R-10: не залишаємо завантажені файли на диску довше, ніж потрібно.

    return render_template("view.html", name=text_content)


@app.route("/yaml")
def yaml_upload():
    return render_template("yaml_test.html", name="")


@app.route("/yaml_hammer", methods=["POST"])
def yaml_hammer():
    """
    V3: yaml.safe_load() замість yaml.load() -- теги на кшталт
    !!python/object/apply: більше НЕ конструюються, довільний Python-код
    виконати неможливо.
    R-04/R-06 (CWE-306): ендпоінт раніше був доступний без автентифікації --
    тепер вимагає дійсний JWT, як і решта чутливих операцій.
    """
    claims, err = require_auth()
    if err:
        return err

    if "file" not in request.files:
        return jsonify({"Error": "Файл не надано"}), 400
    f = request.files["file"]
    try:
        file_path = _safe_upload_path(f.filename, ALLOWED_YAML_EXTENSIONS)
    except ValueError as e:
        return jsonify({"Error": str(e)}), 400
    f.save(file_path)

    try:
        with open(file_path, "r", encoding="utf-8") as yfile:
            y = yfile.read()
        ydata = yaml.safe_load(y)
    except yaml.YAMLError:
        log.exception("Помилка розбору YAML")
        return render_error("Помилка обробки файлу", "Некоректний формат YAML.", 400)
    finally:
        os.remove(file_path)

    return render_template("view.html", name=json.dumps(ydata, ensure_ascii=False))


if __name__ == "__main__":
    # Для простоти локального запуску й регресійних тестів використовується
    # вбудований сервер розробки Flask. У розгортанні -- WSGI-сервер
    # (наприклад, оновлений tornado.wsgi.WSGIContainer, як в оригіналі,
    # або gunicorn) за зворотним проксі з термінацією TLS (R-14).
    app.run(host="127.0.0.1", port=app_port, debug=False)
