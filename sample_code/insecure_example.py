import pickle
import sqlite3
import subprocess


def run_query(username: str) -> list[tuple]:
    conn = sqlite3.connect("users.db")
    query = f"SELECT * FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchall()


def run_command(user_input: str) -> str:
    return subprocess.check_output(f"ls {user_input}", shell=True, text=True)


def load_payload(data: bytes):
    return pickle.loads(data)
