import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)
TOP_PRODUCTS = "SELECT name, sold FROM products ORDER BY sold DESC LIMIT 10"


@app.route("/report")
def report():
    title = request.args.get("title", "")
    db = sqlite3.connect("shop.db")
    rows = db.execute(TOP_PRODUCTS).fetchall()
    return jsonify(title=title, rows=rows)
