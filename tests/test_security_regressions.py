"""
Регресійні тести, що закріплюють виправлення вразливостей V1-V5.

Кожен тест названий за ідентифікатором вразливості з
security/evidence/manual_verification.md та відтворює той самий
сценарій/навантаження, яким було підтверджено експлуатованість у baseline-
версії, перевіряючи, що у fixed-версії він більше НЕ спрацьовує, а легітимна
функціональність при цьому зберігається.
"""

import datetime
import os

import jwt
import pytest


# ---------------------------------------------------------------------------
# V1 — SQL-ін'єкція в /search (CWE-89)
# ---------------------------------------------------------------------------
class TestV1SqlInjectionFixed:
    def test_union_based_injection_no_longer_leaks_user_table(self, client, admin_token):
        payload = {"search": "nonexistent' UNION SELECT username, password_hash, 'x' FROM user -- "}
        resp = client.post("/search", json=payload, headers={"Authorization": admin_token})
        assert resp.status_code == 200
        data = resp.get_json()
        # Baseline повертав [["admin", "admin123", "x"]] -- тепер весь рядок
        # трактується буквально як значення username, збігів немає.
        assert data == []

    def test_single_quote_no_longer_breaks_query(self, client, admin_token):
        resp = client.post(
            "/search", json={"search": "a'"}, headers={"Authorization": admin_token}
        )
        # Baseline: 404 з текстом sqlite3.OperationalError. Fixed: коректна,
        # порожня відповідь без розкриття внутрішньої помилки.
        assert resp.status_code == 200
        assert resp.get_json() == []

    def test_legitimate_search_still_works(self, client, admin_token):
        # Функціональна регресія: звичайний пошук повинен і далі працювати.
        resp = client.post(
            "/search", json={"search": "no_such_username_12345"}, headers={"Authorization": admin_token}
        )
        assert resp.status_code == 200
        assert isinstance(resp.get_json(), list)


# ---------------------------------------------------------------------------
# V2 — SSTI через render_template_string (CWE-1336 / CWE-94)
# ---------------------------------------------------------------------------
class TestV2SstiFixed:
    def test_404_handler_does_not_evaluate_jinja_expression(self, client):
        resp = client.get("/does-not-exist{{7*7}}")
        assert resp.status_code == 404
        body = resp.get_data(as_text=True)
        # Критично: "49" НЕ повинно з'являтися -- вираз не обчислюється.
        assert "49" not in body

    def test_404_handler_does_not_execute_rce_payload(self, client):
        payload = "/does-not-exist{{ self.__init__.__globals__.__builtins__.open('/etc/passwd').read() }}"
        resp = client.get(payload)
        assert resp.status_code == 404
        body = resp.get_data(as_text=True)
        assert "root:x:0:0" not in body

    def test_search_error_path_does_not_evaluate_jinja_expression(self, client, admin_token):
        resp = client.post(
            "/search",
            json={"search": "{{7*7}}"},
            headers={"Authorization": admin_token},
        )
        body = resp.get_data(as_text=True)
        assert "49" not in body


# ---------------------------------------------------------------------------
# V3 — Небезпечна десеріалізація YAML (CWE-502)
# ---------------------------------------------------------------------------
class TestV3YamlDeserializationFixed:
    def test_yaml_hammer_requires_authentication(self, client, tmp_path):
        f = tmp_path / "evil.yaml"
        f.write_text("!!python/object/apply:subprocess.check_output\n- [\"id\"]\n")
        with f.open("rb") as fh:
            resp = client.post(
                "/yaml_hammer", data={"file": (fh, "evil.yaml")}, content_type="multipart/form-data"
            )
        assert resp.status_code == 403

    def test_yaml_hammer_rejects_python_object_tag_even_when_authenticated(
        self, client, admin_token, tmp_path
    ):
        f = tmp_path / "evil.yaml"
        f.write_text("!!python/object/apply:subprocess.check_output\n- [\"id\"]\n")
        with f.open("rb") as fh:
            resp = client.post(
                "/yaml_hammer",
                data={"file": (fh, "evil.yaml")},
                content_type="multipart/form-data",
                headers={"Authorization": admin_token},
            )
        body = resp.get_data(as_text=True)
        # Жодних ознак виконання команди ОС (uid=... з результату `id`).
        assert "uid=" not in body
        assert resp.status_code == 400

    def test_yaml_hammer_accepts_legitimate_yaml(self, client, admin_token, tmp_path):
        f = tmp_path / "good.yaml"
        f.write_text("name: Test\nvalue: 42\n")
        with f.open("rb") as fh:
            resp = client.post(
                "/yaml_hammer",
                data={"file": (fh, "good.yaml")},
                content_type="multipart/form-data",
                headers={"Authorization": admin_token},
            )
        assert resp.status_code == 200
        assert "Test" in resp.get_data(as_text=True)


# ---------------------------------------------------------------------------
# V4 — Обхід перевірки підпису JWT (CWE-347 / CWE-639)
# ---------------------------------------------------------------------------
class TestV4JwtSignatureBypassFixed:
    def test_forged_unsigned_token_rejected(self, client):
        import base64
        import json as _json

        def b64url(d):
            return base64.urlsafe_b64encode(d).rstrip(b"=")

        header = b64url(_json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        body = b64url(_json.dumps({"user": "attacker", "iss": "we45"}).encode())
        forged = (header + b"." + body + b"." + b"not_a_real_signature").decode()

        resp = client.get("/get/1", headers={"Authorization": forged})
        assert resp.status_code == 403
        assert resp.get_json()["Error"] == "Invalid Token"

    def test_legitimate_token_still_grants_access(self, client, admin_token):
        resp = client.get("/get/1", headers={"Authorization": admin_token})
        assert resp.status_code == 200
        assert "cc_num" in resp.get_json()

    def test_no_idor_enumeration_without_valid_signature(self, client):
        import base64
        import json as _json

        def b64url(d):
            return base64.urlsafe_b64encode(d).rstrip(b"=")

        header = b64url(_json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        body = b64url(_json.dumps({"user": "attacker"}).encode())
        forged = (header + b"." + body + b"." + b"garbage").decode()

        for cust_id in range(1, 6):
            resp = client.get("/get/{}".format(cust_id), headers={"Authorization": forged})
            assert resp.status_code == 403


# ---------------------------------------------------------------------------
# V5 — Жорстко закодований ключ підпису JWT (CWE-798 / CWE-321)
# ---------------------------------------------------------------------------
class TestV5HardcodedKeyFixed:
    def test_token_signed_with_old_hardcoded_secret_is_rejected(self, client):
        forged = jwt.encode(
            {
                "user": "attacker",
                "iss": "we45",
                "iat": datetime.datetime.utcnow(),
                "nbf": datetime.datetime.utcnow(),
                "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=240),
            },
            "secret",  # оригінальний жорстко закодований ключ з baseline
            algorithm="HS256",
        )
        resp = client.post(
            "/fetch/customer", json={"id": 1}, headers={"Authorization": forged}
        )
        assert resp.status_code == 403

    def test_app_refuses_to_start_without_required_secrets(self, monkeypatch):
        """
        Структурна гарантія: без змінних середовища застосунок не повинен
        навіть імпортуватися (RuntimeError одразу при завантаженні модуля),
        тобто повторити помилку з жорстко закодованим ключем архітектурно
        неможливо.
        """
        import importlib
        import subprocess
        import sys

        env = {k: v for k, v in os.environ.items() if k not in (
            "SECRET_KEY_HMAC", "FLASK_SECRET_KEY", "SEED_ADMIN_PASSWORD"
        )}
        proc = subprocess.run(
            [sys.executable, "-c", "import app"],
            cwd=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixed", "app")),
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        assert "Відсутні обов'язкові змінні середовища" in proc.stderr
