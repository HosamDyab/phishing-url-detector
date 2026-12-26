"""Lexical features. Everything is computed from the URL text, no network access."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

COUNTED = {
    "dot": ".", "hyphen": "-", "underline": "_", "slash": "/", "questionmark": "?", "equal": "=",
    "at": "@", "and": "&", "tilde": "~", "comma": ",", "plus": "+", "asterisk": "*", "percent": "%",
}
FEATURES = [f"qty_{name}_url" for name in COUNTED] + [
    "length_url", "qty_dot_domain", "qty_hyphen_domain", "qty_vowels_domain", "domain_length",
    "domain_in_ip", "server_client_domain", "qty_dot_directory", "qty_hyphen_directory",
    "directory_length", "qty_dot_file", "file_length", "qty_params", "params_length", "email_in_url",
]
EMAIL = re.compile(r"[\w.+-]+(?:@|%40)[\w-]+\.[\w.-]+")


def split_url(url: str) -> tuple[str, str, str, str, str]:
    """Return (url without scheme, host, directory, file, query)."""
    url = url.strip()
    if "://" not in url:
        url = f"http://{url}"
    parts = urlsplit(url)
    host = parts.hostname or ""
    if not host:
        raise ValueError("URL has no host")
    slash = parts.path.rfind("/") + 1
    return url.split("://", 1)[1], host, parts.path[:slash], parts.path[slash:], parts.query


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def extract(url: str) -> dict[str, float]:
    bare, host, directory, file, query = split_url(url)
    values = {f"qty_{name}_url": bare.count(char) for name, char in COUNTED.items()}
    values.update({
        "length_url": len(bare),
        "qty_dot_domain": host.count("."),
        "qty_hyphen_domain": host.count("-"),
        "qty_vowels_domain": sum(host.count(v) for v in "aeiou"),
        "domain_length": len(host),
        "domain_in_ip": int(is_ip(host)),
        "server_client_domain": int("server" in host or "client" in host),
        "qty_dot_directory": directory.count("."),
        "qty_hyphen_directory": directory.count("-"),
        "directory_length": len(directory),
        "qty_dot_file": file.count("."),
        "file_length": len(file),
        "qty_params": query.count("&") + 1 if query else 0,
        "params_length": len(query),
        "email_in_url": int(bool(EMAIL.search(bare))),
    })
    return {name: float(values[name]) for name in FEATURES}
