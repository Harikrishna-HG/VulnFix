"""Create lab.db with a users table and two sample rows."""
import sqlite3

con = sqlite3.connect("lab.db")
con.execute("DROP TABLE IF EXISTS users")
con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
con.executemany(
    "INSERT INTO users (name) VALUES (?)",
    [("alice",), ("bob",)],
)
con.commit()
con.close()
print("lab.db created with users: alice, bob")
