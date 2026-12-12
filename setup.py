"""
Olympus Ripper + Olympus Incident Responder
(c) 2026 Olympus Cyber. All rights reserved.
"""
from setuptools import setup, find_packages

setup(
    name="olympus-ripper",
    version="1.4.0",
    description="Olympus Ripper forensic artifact parser and Olympus Incident Responder, by Olympus Cyber",
    author="Olympus Cyber",
    author_email="olympuscybersec@gmail.com",
    url="https://github.com/olympuscyber/olympus-ripper",
    packages=find_packages(exclude=["tests"]),
    include_package_data=True,
    package_data={"olympus_ir": ["catalog/*.yaml", "catalog/playbooks/*.yaml", "templates/*.html",
                                 "static/*", "scripts/*.ps1"]},
    python_requires=">=3.10",
    install_requires=[
        "regipy>=4.0.0",
        "python-registry>=1.3.1",
    ],
    extras_require={
        "ir": ["fastapi>=0.110", "uvicorn>=0.29", "jinja2>=3.1", "python-multipart>=0.0.9",
               "pyyaml>=6.0", "cryptography>=42"],
        "azure": ["azure-identity>=1.15"],
        "dev": ["pytest", "httpx", "black", "mypy"],
    },
    entry_points={
        "console_scripts": [
            "oripper=olympus_ripper.cli:main",
            "oir=olympus_ir.app:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Programming Language :: Python :: 3",
    ],
)
