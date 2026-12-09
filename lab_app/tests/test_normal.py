"""Normal-behaviour tests for the lab app.

These are the regression tests re-run during validation (build-guide Step 10):
they must still pass after a patch is applied.
"""
import os
import sqlite3
import tempfile

import pytest

from lab_app import app as lab


@pytest.fixture
def client(tmp_path, monkeypatch):
    # Point the app at a throwaway database in a temp folder.
    db = tmp_path / "lab.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    con.executemany("INSERT INTO users (name) VALUES (?)", [("alice",), ("bob",)])
    con.commit()
    con.close()
    monkeypatch.chdir(tmp_path)
    lab.app.config.update(TESTING=True)
    return lab.app.test_client()


def test_user_known_name_returns_row(client):
    resp = client.get("/user?name=alice")
    assert resp.status_code == 200
    assert b"alice" in resp.data


def test_user_unknown_name_returns_none(client):
    resp = client.get("/user?name=nobody")
    assert resp.status_code == 200
    assert b"nobody" not in resp.data


def test_hello_greets_name(client):
    resp = client.get("/hello?name=alice")
    assert b"Hello alice" in resp.data
