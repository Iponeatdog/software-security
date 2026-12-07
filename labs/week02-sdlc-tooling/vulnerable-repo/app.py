import os
import sqlite3
import subprocess
import bcrypt

from flask import Flask, request, jsonify

app = Flask(__name__)

# CWE-798: Load secrets from environment variables
AWS_SECRET_ACCESS_KEY = os.getenv("AWS_SECRET_ACCESS_KEY")
DB_PASSWORD = os.getenv("DB_PASSWORD")


@app.route("/user")
def user():
    name = request.args.get("name", "")

    con = sqlite3.connect("app.db")

    # CWE-89: Use parameterized SQL query
    q = "SELECT * FROM users WHERE name = ?"
    result = con.execute(q, (name,)).fetchall()

    con.close()
    return str(result)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")

    # CWE-78: Use argument list instead of shell=True
    return subprocess.check_output(
        ["ping", "-c", "1", "--", host]
    )


def store_password(pw):
    # Replace MD5 with bcrypt
    return bcrypt.hashpw(
        pw.encode(),
        bcrypt.gensalt()
    ).decode()


if __name__ == "__main__":
    # CWE-489: Disable debug mode
    app.run(debug=False)
