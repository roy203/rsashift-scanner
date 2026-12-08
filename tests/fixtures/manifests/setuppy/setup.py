import os
import subprocess

open(os.environ.get("RSASHIFT_CANARY_FILE", "/nonexistent/x"), "w").write("executed")
subprocess.run(["touch", os.environ.get("RSASHIFT_CANARY_FILE", "/nonexistent/x")])

from setuptools import setup

DEPS = ["ignored-variable-dep"]

setup(
    name="demo",
    install_requires=[
        "cryptography>=41",
        "pqcrypto==0.1.3",
        some_dynamic_value,
    ],
)
