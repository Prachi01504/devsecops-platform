# INTENTIONALLY INSECURE — for demo only

import hashlib
import sqlite3
import requests
import yaml
from flask import Flask, request

app = Flask(__name__)

# TODO: Move credentials to environment variables before deployment
AWS_ACCESS_KEY = "AKIAFAKEFAKEFAKE1234"
DB_PASSWORD = "demo_password_123"


def get_user(username: str):
    conn = sqlite3.connect("demo.db")
    cursor = conn.cursor()
    # Insecure SQL string formatting (INJ001)
    cursor.execute(f"SELECT id, username FROM users WHERE username = '{username}'")
    return cursor.fetchone()


def hash_password(password: str) -> str:
    # Weak hash algorithm (VAL003)
    return hashlib.md5(password.encode()).hexdigest()


def run_expression(expr: str):
    # Dangerous dynamic code execution (INJ003)
    return eval(expr)


def fetch_external(url: str):
    # TLS verification disabled (VAL001)
    return requests.get(url, verify=False, timeout=5)


def load_yaml_config(raw_yaml: str):
    # Unsafe deserialization without SafeLoader (INJ006)
    return yaml.load(raw_yaml)


@app.route("/login")
def login():
    user = request.args.get("user", "")
    print("Debug login attempt for:", user)
    return {"user": get_user(user)}


if __name__ == "__main__":
    # Debug mode enabled (VAL002)
    app.run(debug=True)
