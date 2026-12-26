import os
from setuptools import find_packages, setup

here = os.path.abspath(os.path.dirname(__file__))
about = {}
with open(os.path.join(here, "sample", "__version__.py")) as f:
    exec(f.read(), about)

setup(name="sample-plain-setup", version=about["__version__"], packages=find_packages())
