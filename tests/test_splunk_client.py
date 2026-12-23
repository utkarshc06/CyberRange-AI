import os
import secrets
import ssl
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

from backend.splunk_client import SplunkClient, SplunkError


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {
            "SPLUNK_URL": "https://lab.invalid:8089",
            "SPLUNK_USERNAME": "tester",
            "SPLUNK_PASSWORD": secrets.token_hex(),
            "SPLUNK_TIMEOUT_SECONDS": "7",
            "SPLUNK_CA_FILE": "",
        }))
        self.factory = self.enterContext(patch("backend.splunk_client.http.client.HTTPSConnection"))
        self.conn = self.factory.return_value
        self.response = self.conn.getresponse.return_value
        self.response.status = 200
        self.client = SplunkClient()

    def test_search(self):
        self.response.read.return_value = (
            b'{"preview":true,"result":{"index":"main","count":"1"}}\n'
            b'{"result":{"index":"main","count":"2"}}\n'
            b'{"result":{"index":"linux","count":"4"}}'
        )
        self.assertEqual(self.client.event_counts(), {"main": 2, "linux": 4})
        args, opts = self.factory.call_args
        self.assertEqual(args, ("lab.invalid", 8089))
        self.assertEqual(opts["timeout"], 7)
        self.assertTrue(opts["context"].check_hostname)
        self.assertEqual(opts["context"].verify_mode, ssl.CERT_REQUIRED)
        args, opts = self.conn.request.call_args
        self.assertEqual(args, ("POST", "/services/search/v2/jobs/export"))
        self.assertTrue(opts["headers"]["Authorization"].startswith("Basic "))
        self.assertEqual(parse_qs(opts["body"]), {
            "search": ["search (index=main OR index=linux OR index=suricata OR index=web_security) | stats count by index"],
            "earliest_time": ["-15m"], "latest_time": ["now"], "output_mode": ["json"],
        })
        self.conn.close.assert_called_once()

    def test_empty(self):
        self.response.read.return_value = b""
        self.assertEqual(self.client.event_counts(), {})

    def test_bad_settings(self):
        for key, value in [("URL", "http://lab"), ("URL", "https://user@lab"),
                           ("PASSWORD", ""), ("TIMEOUT_SECONDS", "nan"), ("TIMEOUT_SECONDS", "0")]:
            with self.subTest(key=key), patch.dict(os.environ, {"SPLUNK_" + key: value}):
                with self.assertRaises(SplunkError):
                    SplunkClient()
        self.factory.assert_not_called()

    def test_http_errors_and_redirects(self):
        for status in [302, 401, 403, 404, 500]:
            self.response.status = status
            with self.assertRaisesRegex(SplunkError, str(status)):
                self.client.event_counts()
        self.assertEqual(self.conn.request.call_count, 5)
        self.response.read.assert_not_called()

    def test_transport_errors(self):
        for error in [TimeoutError, ssl.SSLCertVerificationError, ConnectionError]:
            self.conn.request.side_effect = error("sensitive")
            with self.assertRaises(SplunkError) as caught:
                self.client.event_counts()
            self.assertNotIn("sensitive", str(caught.exception))
        self.assertEqual(self.conn.close.call_count, 3)

    def test_invalid_export(self):
        for body in [b"bad", b'{"messages":[{"type":"ERROR","text":"sensitive"}]}',
                     b'{"result":{"index":"other","count":"9"}}',
                     b'{"result":{"index":"main","count":"-1"}}']:
            self.response.read.return_value = body
            with self.assertRaises(SplunkError) as caught:
                self.client.event_counts()
            self.assertNotIn("sensitive", str(caught.exception))