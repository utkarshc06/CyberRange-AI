"""Local lab trust scoped to a VM-confirmed public certificate."""

import hashlib
import http.client
from pathlib import Path
import socket
import ssl

FINGERPRINT = "281eada73ab6ca38bbae78839a137d622c071541aa3576bfb6c0cda5d76b0b82"
ADDRESS = "192.168.19.128"
NAME = "SplunkServerDefaultCert"


def lab_context():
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
