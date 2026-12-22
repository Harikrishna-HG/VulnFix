"""Create lab.db for the lab app: a users table with two sample rows.

    python lab_app/init_db.py          (writes lab.db in the current folder)

The lab app opens "lab.db" relative to the folder it runs in, so run this
from the same folder you start the app from (the repository root).
"""
import sqlite3


def create(path: str = "lab.db") -> None:
    """(Re)create the users table at `path` with the rows alice and bob."""
    con = sqlite3.connect(path)
    con.execute("DROP TABLE IF EXISTS users")
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    con.executemany("INSERT INTO users (name) VALUES (?)", [("alice",), ("bob",)])
    con.commit()
    con.close()


if __name__ == "__main__":
    create()
    print("lab.db created with users: alice, bob")
