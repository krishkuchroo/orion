import subprocess

from flask import Flask, request

app = Flask(__name__)


def ping_host(host):
    result = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True)
    return result.stdout


@app.route("/ping", methods=["POST"])
def ping():
    host = request.form["host"]
    return ping_host(host), 200, {"Content-Type": "text/plain"}
