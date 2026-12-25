import importlib
import os
import sys
import tempfile

import pytest

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixed", "app"))


@pytest.fixture(scope="session")
def app_module():
    """
    Імпортує виправлений застосунок (fixed/app/app.py) з ізольованою,
    тимчасовою БД SQLite і випадковими секретами, згенерованими лише для
    цього тестового прогону (жодні реальні/production секрети не
    використовуються і не зберігаються в репозиторії).
    """
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)

    os.environ["SECRET_KEY_HMAC"] = "test-only-" + os.urandom(16).hex()
    os.environ["FLASK_SECRET_KEY"] = "test-only-" + os.urandom(16).hex()
    os.environ["SEED_ADMIN_PASSWORD"] = "Test-Admin-" + os.urandom(8).hex()
    os.environ["DATABASE_URL"] = "sqlite:///" + db_path

    sys.path.insert(0, APP_DIR)
    if "app" in sys.modules:
        del sys.modules["app"]
    appmod = importlib.import_module("app")

    yield appmod

    os.remove(db_path)


@pytest.fixture()
def client(app_module):
    app_module.app.testing = True
    return app_module.app.test_client()


@pytest.fixture()
def admin_token(client):
    resp = client.post(
        "/login",
        json={"username": "admin", "password": os.environ["SEED_ADMIN_PASSWORD"]},
    )
    assert resp.status_code == 200
    return resp.headers["Authorization"]
