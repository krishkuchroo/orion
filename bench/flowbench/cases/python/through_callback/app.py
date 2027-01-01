import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def with_connection(work):
    conn = sqlite3.connect("shop.db")
    try:
        return work(conn)
    finally:
        conn.close()


@app.route("/search")
def search():
    term = request.args.get("q", "")

    def find(conn):
        return conn.execute(f"SELECT name FROM products WHERE name LIKE '%{term}%'").fetchall()

    return jsonify(with_connection(find))
