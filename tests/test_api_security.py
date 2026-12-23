"""Offline API boundary tests with temporary evidence."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import httpx

from backend.api import Store, create_app


class Boundary(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "api.db"
        self.source = Mock()
        self.source.fired.return_value = [("private-id", "untrusted-title", 1)]
        Store(self.path).ingest(self.source)
        self.app = create_app(self.source, self.path)
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://localhost"))

    async def test_site_policy(self):
        for headers in ({"Origin": "null"}, {"Origin": "http://localhost:9876"},
                        {"Sec-Fetch-Site": "cross-site"}):
            r = await self.client.get("/health", headers=headers)
            self.assertEqual(r.status_code, 403)
            self.assertNotIn("access-control-allow-origin", r.headers)
        r = await self.client.get("/health", headers={"Origin": "http://localhost"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertEqual((await self.client.get("/docs")).status_code, 404)

    async def test_nonlocal_peer(self):
        transport = httpx.ASGITransport(app=self.app, client=("192.0.2.1", 5000))
        async with httpx.AsyncClient(transport=transport) as c:
            self.assertEqual((await c.get("http://localhost/health")).status_code, 403)

    async def test_limits(self):
        async def chunks():
            yield b" " * 5000
            yield b" " * 5000
        for payload in (chunks(), b"x"*8193):
            r = await self.client.post("/copilot", content=payload,
                                       headers={"Content-Type": "application/json"})
            self.assertEqual(r.status_code, 413)
        self.assertEqual((await self.client.post("/copilot", content="x")).status_code, 415)
        self.assertEqual((await self.client.post("/incidents/1/analysis", json={})).status_code, 413)

    async def test_report_and_validation(self):
        for url in ("/incidents", "/detections", "/incidents/1/report", "/incidents/1/timeline",
                    "/incidents/1/detail", "/incidents/private-id/report", "/dashboard?hours=private-id"):
            r = await self.client.get(url)
            self.assertNotIn("private-id", r.text)
            self.assertNotIn("untrusted-title", r.text)
        r = await self.client.get("/incidents/1/report")
        self.assertEqual(r.headers["content-disposition"], 'attachment; filename="incident-1.txt"')
        self.assertEqual((await self.client.get("/incidents/%2E%2E/report")).status_code, 422)
        self.source.evidence.assert_not_called()

    def test_health_suppresses_unreviewed_errors(self):
        from backend.collection import failure
        from backend.splunk_client import SplunkError
        self.assertEqual(failure(SplunkError("HTTP 403. private diagnostic")), "HTTP 403")
        self.assertEqual(failure(SplunkError("untrusted server detail")), "Splunk request failed")
        self.assertEqual(failure(RuntimeError("private database path")), "SQLite error")

    async def test_generic_error(self):
        with patch.object(Store, "read", side_effect=RuntimeError("internal-info")):
            r = await self.client.get("/incidents")
        self.assertEqual(r.status_code, 500)
        self.assertNotIn("internal-info", r.text)
