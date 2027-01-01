import os
from shlex import quote

from flask import Flask, request

app = Flask(__name__)


@app.route("/thumbnails", methods=["POST"])
def make_thumbnail():
    name = quote(request.form["name"])
    status = os.system("convert uploads/" + name + " -resize 200x200 thumbs/" + name)
    return {"ok": status == 0}
