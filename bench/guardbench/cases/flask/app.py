from functools import wraps

from flask import Blueprint, Flask, abort, request
from flask_httpauth import HTTPBasicAuth
from flask_jwt_extended import jwt_required
from flask_login import login_required
from flask_security import roles_required

app = Flask(__name__)
auth = Blueprint("auth", __name__)
auth_bp = Blueprint("auth_bp", __name__)
basic_auth = HTTPBasicAuth()


def check_user(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "user" not in request.cookies:
            abort(401)
        return view(*args, **kwargs)
    return inner


@app.route("/")
def index():
    return "hello"


@app.route("/account/<name>")
@login_required
def account(name):
    return name


@login_required
@app.route("/above/<name>")
def above(name):
    return name


@app.get("/admin/<name>")
@roles_required("admin")
def admin(name):
    return name


@app.post("/items/<name>")
def create_item(name):
    return name


@auth.route("/login")
@auth.route("/signin")
def login():
    return "form"


@auth_bp.route("/register")
@auth_bp.route("/signup")
def register():
    return "form"


@app.route("/jwt/<name>")
@jwt_required()
def with_jwt(name):
    return name


@app.route("/maybe/<name>")
@jwt_required(optional=True)
def maybe(name):
    return name


@app.route("/basic/<name>")
@basic_auth.login_required
def basic(name):
    return name


@app.route("/custom/<name>")
@check_user
def custom(name):
    return name
