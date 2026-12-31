"""INTENTIONALLY VULNERABLE: SAST test fixture only.
Do not deploy, import into real code, or merge into a production branch.
"""
import hashlib
import pickle
import random
import sqlite3
import subprocess

import requests
import yaml
from flask import Blueprint, request, send_file
from markupsafe import escape

bp = Blueprint("sast_fixture", __name__)  # deliberately never registered

# EXPECT CWE-798: hardcoded credential (fake value)
DB_PASSWORD = "FakeP@ssw0rd-for-sast-test"


@bp.route("/user")
def sql_injection():
    name = request.args.get("name", "")
    db = sqlite3.connect("test.db")
    # EXPECT CWE-89: SQL injection
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())


@bp.route("/ping")
def command_injection():
    host = request.args.get("host", "")
    # EXPECT CWE-78: OS command injection
        # FIXED CWE-78: no shell, host passed as a separate argument
    return subprocess.check_output(["ping", "-c", "1", "--", host])


@bp.route("/file")
def path_traversal():
    # EXPECT CWE-22: path traversal
    return send_file("/srv/files/" + request.args.get("f", ""))


@bp.route("/hello")
def reflected_xss():
    # EXPECT CWE-79: cross-site scripting
    return "<h1>Hello " + request.args.get("n", "") + "</h1>"


@bp.route("/fetch")
def ssrf():
    # EXPECT CWE-918: server-side request forgery
    return requests.get(request.args.get("url", ""), timeout=5).text


@bp.route("/load", methods=["POST"])
def unsafe_deserialization():
    # EXPECT CWE-502: untrusted deserialization (two findings)
    a = pickle.loads(request.data)
    b = yaml.load(request.data, Loader=yaml.Loader)
    return f"{a} {b}"


def weak_crypto(password):
    # EXPECT CWE-327/328: weak hash for passwords
    return hashlib.md5(password.encode()).hexdigest()


def weak_token():
    # EXPECT CWE-338: predictable random used for a token
    return str(random.random())


# Safe controls: a finding on any of these is a false positive
@bp.route("/safe/user")
def safe_sql():
    db = sqlite3.connect("test.db")
    query = "SELECT * FROM users WHERE name = ?"
    return str(db.execute(query, (request.args.get("name", ""),)).fetchall())


@bp.route("/safe/hello")
def safe_html():
    return f"<h1>Hello {escape(request.args.get('n', ''))}</h1>"
