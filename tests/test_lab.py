import os
import secrets
import ssl
import unittest
from unittest.mock import patch, MagicMock

from backend.lab_tls import LabConnection, ADDRESS, lab_context
from backend.splunk_client import SplunkClient, SplunkError


class LabTests(unittest.TestCase):
    def test_wrong_destination(self):
        with self.assertRaises(ssl.SSLError):
            LabConnection("other.invalid", 8089).connect()

    @patch("backend.lab_tls.Path.read_text", return_value="invalid")
    def test_bad_certificate(self, read):
        with self.assertRaises(ValueError):
            lab_context()

    @patch("backend.lab_tls.socket.create_connection")
    def test_changed_peer(self, connect):
        context = MagicMock()
        context.wrap_socket.return_value.getpeercert.return_value = b"other"
        conn = LabConnection(ADDRESS, 8089, context=context)
        with self.assertRaises(ssl.SSLCertVerificationError):
            conn.connect()
        context.wrap_socket.return_value.close.assert_called_once()

    def setUp(self):
        self.enterContext(patch.dict(os.environ, {
            "SPLUNK_URL": "https://lab.invalid:8089", "SPLUNK_USERNAME": "tester",
            "SPLUNK_PASSWORD": secrets.token_hex()
        }, clear=True))
        self.enterContext(patch("backend.splunk_client.lab_context"))
        self.factory = self.enterContext(patch("backend.splunk_client.LabConnection"))
        self.client = SplunkClient(lab=True)

    def test_masked_login_does_not_mutate_environment(self):
        from backend.serve import login
        sentinel = secrets.token_hex()
        before = dict(os.environ)
        with patch("backend.serve.askstring", return_value=sentinel):
            client = login()
        self.assertEqual((client.host, client.port), (ADDRESS, 8089))
        self.assertTrue(before == dict(os.environ))
        self.assertNotIn(sentinel, repr(client))
        self.assertNotIn(sentinel, repr(vars(client)))

    def test_reject_unapproved_search_before_transport(self):
        from backend.queries import SYSMON_EVIDENCE
        reviewed = self.client._request(SYSMON_EVIDENCE, "-15m")
        for change in (dict(search="unapproved"), dict(earliest_time="-1h"),
                       dict(exec_mode="oneshot"), dict(max_time=45)):
            with self.assertRaisesRegex(SplunkError, "Unreviewed"):
                self.client._post(dict(reviewed, **change))
        self.factory.assert_not_called()

    def test_account_error_no_retry(self):
        response = self.factory.return_value.getresponse.return_value
        response.status = 500
        response.read.return_value = b"password change required"
        with self.assertRaisesRegex(SplunkError, "password change"):
            self.client.event_counts()
        self.factory.assert_called_once()

    def test_oneshot(self):
        first, second = MagicMock(), MagicMock()
        first.status, second.status = 500, 200
        first.read.return_value = b"export failed"
        second.read.return_value = b'{"results":[{"index":"linux","count":"5"}]}'
        self.factory.return_value.getresponse.side_effect = [first, second]
        with patch("builtins.print"):
            self.assertEqual(self.client.event_counts(history=True), {"linux": 5})
        request = self.factory.return_value.request.call_args
        self.assertEqual(request.args, ("POST", "/services/search/jobs"))
        self.assertIn("earliest_time=-7d", request.kwargs["body"])
        self.assertIn("exec_mode=oneshot", request.kwargs["body"])

    def test_admin_request(self):
        response = self.factory.return_value.getresponse.return_value
        response.status = 500
        response.read.return_value = (
            b'{"messages":[{"type":"ERROR","text":"For security reasons, the admin '
            b'on this account has requested that you change your password"}]}'
        )
        with self.assertRaisesRegex(SplunkError, "account password change requirement"):
            self.client.event_counts()
        self.factory.assert_called_once()

    def test_unrelated_keywords(self):
        response = self.factory.return_value.getresponse.return_value
        response.status = 500
        response.read.return_value = b"password service unavailable after network change"
        with self.assertRaisesRegex(SplunkError, "Unclassified"):
            self.client.event_counts()
        self.factory.assert_called_once()

class SettingsTests(unittest.TestCase):
    def test_missing_pin_blocks_live_tls(self):
        with patch("backend.lab_tls.FINGERPRINT", ""):
            with self.assertRaisesRegex(ValueError, "Configure"):
                lab_context()

    def test_placeholder_and_unexpected_fields_rejected(self):
        from pathlib import Path
        from backend.lab_tls import settings
        example = Path("lab.example.toml").read_text()
        valid = example.replace("REPLACE_WITH_VERIFIED_SHA256", "a" * 64)
        path = MagicMock()
        path.read_text.return_value = valid
        self.assertEqual(settings(path)[2], "a" * 64)
        for invalid in (example, valid + 'extra = "unexpected"', valid.replace("192.0.2.1", "8.8.8.8")):
            path.read_text.return_value = invalid
            with self.assertRaises(ValueError):
                settings(path)
