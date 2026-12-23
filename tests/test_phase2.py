import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import httpx

from backend.alerts import AlertClient, ROOT
from backend.api import Store, create_app
from backend.splunk_client import SplunkError


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.client = AlertClient.__new__(AlertClient)
        self.client.host = "lab.invalid"
        self.client.port = 8089
        self.client.timeout = 15
        self.client._context = Mock()
        self.client._token = ""
        self.client._connection = Mock()
        self.conn = self.client._connection.return_value

    def page(self, entries, total):
        response = Mock(status=200)
        response.read.return_value = json.dumps(dict(entry=entries, paging=dict(total=total)))
        return response

    def test_pages_and_detail(self):
        self.conn.getresponse.side_effect = [
            self.page([{"name": "-"}], 2),
            self.page([{"name": "Login #1"}], 2),
            self.page([{"content": {"sid": "job", "trigger_time": "42"}}], 1),
        ]
        self.assertEqual(list(self.client.fired()), [("job", "Login #1", 42)])
        calls = self.conn.request.call_args_list
        self.assertTrue(all(c.args[0] == "GET" for c in calls))
        self.assertIn("offset=1", calls[1].args[1])
        self.assertTrue(calls[2].args[1].startswith(ROOT + "/Login%20%231?"))
        self.assertEqual(self.conn.close.call_count, 3)

    def test_empty(self):
        self.conn.getresponse.return_value = self.page([], 0)
        self.assertEqual(list(self.client.fired()), [])

    def test_incomplete_or_invalid(self):
        for response in [self.page([], 1), self.page([{"name": "../x"}], 1), Mock(status=403),
                         Mock(status=302), Mock(status=401)]:
            self.conn.getresponse.return_value = response
            with self.assertRaises(SplunkError):
                list(self.client.fired())


class ApiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "test.sqlite3"
        self.source = Mock()
        self.source.fired.return_value = [("a", "one", 10), ("b", "two", 20)]

    def test_persistence(self):
        self.assertEqual(Store(self.path).ingest(self.source), (2, 2))
        store = Store(self.path)
        self.assertEqual(store.ingest(self.source), (2, 0))
        self.assertEqual([r["rule"] for r in store.read()], ["two", "one"])

    def test_partial_failure(self):
        def broken():
            yield ("a", "one", 1)
            raise SplunkError("failed")
        self.source.fired.side_effect = broken
        store = Store(self.path)
        with self.assertRaises(SplunkError):
            store.ingest(self.source)
        self.assertEqual(store.read(), [])

    async def test_poll_recovery_and_routes(self):
        self.source.fired.side_effect = [SplunkError("HTTP 403")] + [self.source.fired.return_value] * 100
        app = create_app(self.source, self.path, interval=0.05)
        transport = httpx.ASGITransport(app=app)
        async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1"
        ) as client:
            for expected in ("HTTP 403", "ok"):
                async with asyncio.timeout(3):
                    while (await client.get("/health")).json()["status"] != expected:
                        await asyncio.sleep(0.005)
            rows = (await client.get("/incidents?limit=1")).json()
            self.assertEqual(len(rows), 1)
            self.assertNotIn("sid", rows[0])
            self.assertEqual((await client.get("/incidents/2")).json(), rows[0])
            self.assertEqual((await client.get("/incidents/999")).status_code, 404)
            self.assertEqual((await client.get("/incidents?limit=0")).status_code, 422)
            self.assertEqual((await client.post("/incidents")).status_code, 405)
            self.assertEqual((await client.get("http://other.invalid/health")).status_code, 400)

