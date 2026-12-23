"""Local lab trust scoped to a VM-confirmed public certificate."""

import hashlib
import http.client
from pathlib import Path
import socket
import ssl

import ipaddress
import re
import tomllib


def settings(path):
    if not path.exists():
        return "192.0.2.1", "splunk.invalid", "", "replace_me", "192.0.2.2"
    try:
        values = tomllib.loads(path.read_text("utf8"))
        keys = ("address", "name", "sha256", "username", "validation_source")
        address, name, pin, user, source = (values[k] for k in keys)
        if (set(values) == set(keys)
                and all(ipaddress.IPv4Address(ip).is_private and isinstance(ip, str)
                        for ip in (address, source))
                and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", name)
                and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", user)
                and re.fullmatch(r"[a-fA-F0-9]{64}", pin)):
            return address, name, pin.lower(), user, source
    except (KeyError, TypeError, ValueError, OSError):
        pass
    raise ValueError("Invalid lab.local.toml") from None


ADDRESS, NAME, FINGERPRINT, USERNAME, VALIDATION_SOURCE = settings(
    Path(__file__).resolve().parents[1] / "lab.local.toml")


def lab_context():
    if not FINGERPRINT:
        raise ValueError("Configure lab.local.toml before live collection")
    pem = (Path(__file__).resolve().parents[1] / "splunk-lab.pem").read_text("ascii")
    der = ssl.PEM_cert_to_DER_cert(pem)
    if hashlib.sha256(der).hexdigest() != FINGERPRINT:
        raise ValueError("Unexpected lab certificate")
    context = ssl.create_default_context(cadata=der)
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


class LabConnection(http.client.HTTPSConnection):
    def connect(self):
        if (self.host, self.port) != (ADDRESS, 8089):
            raise ssl.SSLError("Unexpected lab destination")
        with socket.create_connection((ADDRESS, 8089), self.timeout) as raw:
            self.sock = self._context.wrap_socket(raw, server_hostname=NAME)
        if hashlib.sha256(self.sock.getpeercert(True)).hexdigest() != FINGERPRINT:
            self.close()
            raise ssl.SSLCertVerificationError("Unexpected peer certificate")
