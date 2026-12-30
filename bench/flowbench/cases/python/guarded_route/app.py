import sqlite3

from flask import Flask, jsonify
from flask_login import LoginManager, login_required

app = Flask(__name__)
login_manager = LoginManager(app)


@app.route("/users")
@login_required
def list_users():
    db = sqlite3.connect("shop.db")
    rows = db.execute("SELECT id, email FROM users").fetchall()
    return jsonify(rows)
