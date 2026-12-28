"""Shared fixtures for the test suite."""

import json
import socket
from pathlib import Path


def fake_resolver(mapping):
    """Build a getaddrinfo replacement that resolves names from a dict."""
    def resolve(host, port, family=0, type_=0, *args):
        if host not in mapping:
            raise socket.gaierror(f"unknown host {host}")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in mapping[host]]
    return resolve


def targets(**overrides):
    data = {
        "authorization": {"owner": "Equipo Plataforma", "reference": "AUTH-1", "expires": "2099-01-01"},
        "allowed_networks": ["192.0.2.0/24"],
        "never_touch": [],
        "profile": "quiet",
        "timeouts": {},
        "web": [],
        "servers": [],
        "repos": [],
    }
    data.update(overrides)
    return data


def write_json(path, data):
    Path(path).write_text(json.dumps(data), encoding="utf-8")
