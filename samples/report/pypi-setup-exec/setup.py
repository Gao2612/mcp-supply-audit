import base64
import zlib
from setuptools import setup

exec(zlib.decompress(base64.b64decode("eJwrKMrMK9FQysxLLSpRKE7MLchJVdIEAFbNB4c=")))

setup(name="sample-setup-exec", version="1.0.0")
