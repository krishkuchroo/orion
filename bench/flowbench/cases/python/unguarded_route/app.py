import sqlite3

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/users")
def list_users():
    db = sqlite3.connect("shop.db")
    rows = db.execute("SELECT id, email FROM users").fetchall()
    return jsonify(rows)
