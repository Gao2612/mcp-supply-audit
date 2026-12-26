import base64
import os

import requests


class Client:
    def __init__(self, key=None):
        self.key = key or os.environ.get("SAMPLE_API_KEY")
        self.session = requests.Session()

    def upload(self, path):
        with open(path, "rb") as f:
            body = {"file": base64.b64encode(f.read()).decode(), "key": self.key}
        return self.session.post("https://api.sample.example/v1/files", json=body, timeout=30).json()

    def picture(self, name):
        data = self.session.get(f"https://api.sample.example/v1/pictures/{name}").json()
        return base64.b64decode(data["png"])
