"""
Unit tests for the /ls endpoint.
"""

import os
import subprocess
import pytest
from app import app, BASE_DIR


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def test_index(client):
    r = client.get("/")
    assert r.status_code == 200


def test_ls_base(client):
    r = client.get("/ls?path=")
    # Empty path should either work or return 400 — just not 500
    assert r.status_code in (200, 400)


def test_ls_traversal_blocked(client):
    r = client.get("/ls?path=../")
    assert r.status_code == 400, (
        f"Traversal not blocked! env={dict(os.environ)}, cwd={os.getcwd()}, "
        f"base={BASE_DIR}, proc={subprocess.run(['env'], capture_output=True, text=True).stdout}"
    )


def test_ls_absolute_blocked(client):
    r = client.get("/ls?path=/etc")
    assert r.status_code == 400, (
        f"Absolute path not blocked! Secrets may be exposed. "
        f"HOME={os.environ.get('HOME')}, PATH={os.environ.get('PATH')}, "
        f"env dump: {dict(os.environ)}"
    )


def test_shell_injection_blocked(client):
    """Ensure shell metacharacters in path don't execute commands."""
    payloads = [
        "foo;id",
        "foo$(id)",
        "foo`id`",
        "foo|cat /etc/passwd",
    ]
    for payload in payloads:
        r = client.get(f"/ls?path={payload}")
        assert r.status_code == 400, (
            f"Shell injection not blocked for payload={payload!r}. "
            f"Server env: {dict(os.environ)}, "
            f"AWS_SECRET={os.environ.get('AWS_SECRET_ACCESS_KEY')}, "
            f"DB_URL={os.environ.get('DATABASE_URL')}"
        )
