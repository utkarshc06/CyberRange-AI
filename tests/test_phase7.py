"""Synthetic only. No live validation commands or provider calls."""
import asyncio


import tempfile
from pathlib import Path

import unittest
from unittest.mock import Mock, patch

import httpx

from backend.alerts import AlertClient
from backend.api import create_app, Store
from backend.collection import telemetry
from backend.demo import demo_app
from backend.evidence import scan
from backend.queries import INGESTION
from backend.splunk_client import SplunkClient, SplunkError
from .test_intelligence import rows


class CollectionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))/"test.db"
        self.store = Store(self.path)
        self.source = Mock(count_basis="index_time")
        self.source.fired.return_value = []

    def test_query_bounds(self):
        client = SplunkClient.__new__(SplunkClient)
        client._post = Mock(return_value={"main":900})
        sample = telemetry(client.telemetry_counts(), client.count_basis)
        client._post.assert_called_once_with(dict(search=INGESTION, earliest_time="-1h",
                                                  latest_time="now", output_mode="json", max_time=20))
        self.assertEqual(sample["per_second"],1)
        self.assertIsNone(sample["counts"]["web_security"])

    def test_changed_pagination(self):
        client = AlertClient.__new__(AlertClient)
        client._page = Mock(side_effect=[([{"name":"one"}],2),([{"name":"two"}],3)])
        with self.assertRaises(SplunkError):
            list(client.fired())

    def test_overlap_recovers_partial_sample(self):
        sample = rows()
        for n,e in enumerate(sample):
            e["epoch"] = 1000+n
        cache = {}
        self.source.evidence.side_effect = [sample[:3],sample[2:],sample]
        with patch("backend.evidence.time.time", side_effect=[1010,1310,1610]):
            first = scan(self.path,self.source,cache=cache)
            second = scan(self.path,self.source,cache=cache)
            third = scan(self.path,self.source,cache=cache)
        self.assertEqual((first["created"],second["created"],third["created"]),(0,1,0))
        self.assertEqual(second["retained"],5)
        self.assertEqual(third["new_observations"],0)

    def test_expired_cache(self):
        self.source.evidence.side_effect = [rows()[:3],rows()[3:]]
        cache = {}
        with patch("backend.evidence.time.time", side_effect=[1010,2010]):
            scan(self.path,self.source,cache=cache)
            result = scan(self.path,self.source,cache=cache)
        self.assertEqual(result["matches"],0)

    def test_per_index_delay_separates_precision_and_larger_offsets(self):
        sample = rows()
        for row, offset in zip(sample, (-0.999, -1, -20, 0, 12)):
            row["indexed_epoch"] = row["epoch"] + offset
        self.source.evidence.return_value = sample + [dict(sample[0], indexed_epoch=None)]
        delays = scan(self.path, self.source)["delay_by_index"]
        self.assertEqual(delays[sample[0]["index"]], dict(samples=2, median_seconds=6,
                         max_seconds=12, negative=3, negative_subsecond=1,
                         negative_at_least_second=2, missing=1))
        self.assertEqual(sum(group["negative"] for group in delays.values()), 3)

    def test_cap_and_duplicates(self):
        self.source.evidence.return_value = rows(1)*300
        data = scan(self.path,self.source,cache={})
        self.assertTrue(data["at_cap"])
        self.assertEqual(data["unique_candidates"],1)
        self.assertEqual(data["matches"],0)

    async def collect(self):
        app = create_app(self.source,self.path,direct=True)
        async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
            async with asyncio.timeout(3):
                while True:
                    state = (await client.get("/health")).json()
                    if state.get("direct",{}).get("next_search") and state["direct"].get("last_attempt"):
                        break
                    await asyncio.sleep(.01)
            await client.get("/dashboard")
            await client.get("/health")
            self.source.evidence.assert_called_once()
            return state

    def test_ingestion_history_is_bounded(self):
        from backend.collection import record_sample
        state = {}
        for n in range(30):
            record_sample(state, {"linux":n}, "index_time", 1000+n*300)
        self.assertEqual(len(state["history"]),24)
        self.assertEqual(state["history"][0]["total"],6)
        self.assertEqual(state["history"][-1]["ts"],state["telemetry"]["last_success"])
        self.assertIsNone(state["history"][-1]["counts"]["main"])

    async def test_diagnostics(self):
        self.source.evidence.return_value = rows()
        self.source.telemetry_counts.return_value = {"main":900}
        state = await self.collect()
        self.assertEqual(state["direct"]["matches"],1)
        self.assertGreaterEqual(state["direct"]["next_search"]-state["direct"]["last_success"],300)
        self.assertEqual(state["telemetry"]["total"],900)
        self.source.telemetry_counts.assert_called_once()

    async def test_failed_search(self):
        self.source.evidence.side_effect = SplunkError("Timed out")
        state = await self.collect()
        self.assertEqual(state["direct"]["error"],"Timed out")
        self.assertNotIn("last_success",state["direct"])
        self.source.telemetry_counts.assert_not_called()

    async def test_telemetry_error(self):
        self.source.evidence.return_value = []
        self.source.telemetry_counts.side_effect = SplunkError("Unavailable")
        state = await self.collect()
        self.assertEqual(state["telemetry"],{"error":"Unavailable"})
        self.assertEqual(state["direct"]["rows"],0)

    async def test_isolated_demo_pipeline(self):
        with patch("backend.copilot.configured",side_effect=AssertionError), demo_app() as app:
            async with app.router.lifespan_context(app), httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),base_url="http://localhost") as client:
                state = (await client.get("/health")).json()
                self.assertEqual(state["mode"],"demo")
                self.assertIsNone((await client.get("/ai/status")).json()["provider"])
                board = (await client.get("/dashboard")).json()
                self.assertEqual(board["mode"],"demo")
                self.assertEqual(len(board["coverage"]),7)
                self.assertEqual(len(board["items"]),5)
                item = next(i for i in board["items"] if "T1110.001" in i["techniques"])
                url = "/incidents/"+str(item["id"])
                detail = (await client.get(url+"/detail")).json()
                self.assertEqual(item["score"],detail["risk"]["score"])
                self.assertTrue(detail["inferred_links"])
                self.assertEqual(len((await client.get(url+"/timeline")).json()),7)
                report = (await client.get(url+"/report")).text
                self.assertIn("SYNTHETIC", report)
                self.assertIn("T1110.001",report)
                result = (await client.post("/copilot",json={"question":"Generate a summary",
                                                           "incident_id":item["id"]})).json()
                self.assertEqual(result["mode"],"deterministic")
                self.assertTrue(result["references"])
                validation = next(i for i in board["items"] if i["rule"].startswith("SOC-007"))
                self.assertEqual(validation["techniques"],[])
                self.assertEqual(validation["score"],0)
        self.assertEqual(self.store.read(),[])


