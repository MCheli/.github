# FAKE scratch test file (deleted after the test)
import os
import subprocess

from flask import Flask, request

app = Flask(__name__)

db_password = "Qz7plainPass91"            # should be flagged (fake)

# should NOT be flagged
password = os.environ["DB_PASSWORD"]
api_key = "api_key"
url = "https://user:${PASS}@host.example.invalid"
PLACEHOLDER = "changeme"


@app.route("/run")
def run():
    # should be flagged by Semgrep (ERROR): user input to a shell and to eval
    subprocess.call("echo " + request.args.get("x"), shell=True)
    return str(eval(request.args.get("y")))
