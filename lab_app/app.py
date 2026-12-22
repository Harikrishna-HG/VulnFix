"""Deliberately vulnerable Flask app -- the test target.

Run only on your own machine, on 127.0.0.1. Each route contains exactly one
instance of one pattern, so the correct answer is always known.
"""
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/")
def index():
    """Home page: links with parameters, so a crawler or a person finds both pages."""
    return (
        '<a href="/user?name=alice">user</a> '
        '<a href="/hello?name=alice">hello</a>'
    )


@app.route("/user")
def user():
    name = request.args.get("name", "")
    con = sqlite3.connect("lab.db")
    # VULNERABLE: SQL injection (CWE-89) -- user input in an f-string query.
    rows = con.execute(
        f"SELECT id, name FROM users WHERE name = '{name}'"
    ).fetchall()
    con.close()
    return {"users": rows}


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # VULNERABLE: reflected XSS (CWE-79) -- user input echoed without escaping.
    return f"<h1>Hello {name}</h1>"


if __name__ == "__main__":
    # VULNERABLE: debug mode enabled (CWE-489).
    app.run(host="127.0.0.1", port=5000, debug=True)
