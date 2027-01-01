import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/products")
def products():
    category = request.args.get("category", "")
    db = sqlite3.connect("shop.db")
    sql = "SELECT name, price FROM products WHERE category = '" + category + "'"
    rows = db.execute(sql).fetchall()
    return jsonify(rows)
