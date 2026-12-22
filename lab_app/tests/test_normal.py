"""Normal-behaviour tests for the lab app.

These are the regression tests that validation re-runs on the patched copy:
a correct fix must stop the attack AND keep all of these passing.
"""
import sqlite3

import pytest

from lab_app import app as lab


@pytest.fixture
def client(tmp_path, monkeypatch):
    """A test client whose lab.db is a throwaway copy in a temp folder."""
    db = tmp_path / "lab.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    con.executemany("INSERT INTO users (name) VALUES (?)", [("alice",), ("bob",)])
    con.commit()
    con.close()
    monkeypatch.chdir(tmp_path)
    lab.app.config.update(TESTING=True)
    return lab.app.test_client()


def test_index_links_to_both_pages(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"/user?name=" in resp.data and b"/hello?name=" in resp.data


def test_user_known_name_returns_row(client):
    resp = client.get("/user?name=alice")
    assert resp.status_code == 200
    assert resp.get_json() == {"users": [[1, "alice"]]}


def test_user_unknown_name_returns_none(client):
    resp = client.get("/user?name=nobody")
    assert resp.status_code == 200
    assert resp.get_json() == {"users": []}


def test_hello_greets_name(client):
    resp = client.get("/hello?name=alice")
    assert resp.status_code == 200
    assert b"Hello alice" in resp.data
