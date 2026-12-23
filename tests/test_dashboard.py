import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

import httpx

from backend.api import create_app, Store
from backend.evidence import scan
from .test_intelligence import rows


class Dashboard(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))/"db"
        self.source = Mock()
        app = create_app(self.source,self.path)
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),base_url="http://localhost"))

    async def test_incident_window_uses_last_activity_inclusive_utc(self):
        from unittest.mock import patch
        now = 1800000000
        ages = [0,86400,86401,7*86400,7*86400+1,30*86400,30*86400+1,-1]
        self.source.fired.return_value = [(str(age),"test",now-age) for age in ages]
        Store(self.path).ingest(self.source)
        with patch("backend.dashboard.time.time",return_value=now):
            for hours in (24,168,720):
                view=(await self.client.get(f"/dashboard?hours={hours}")).json()
                self.assertEqual(view["start"],now-hours*3600)
                self.assertEqual([now-item["triggered"] for item in view["items"]],
                                 [age for age in ages if 0<=age<=hours*3600])
        self.assertEqual(len(Store(self.path).read()),len(ages))
        self.source.evidence.assert_not_called()

    async def test_empty_and_range(self):
        self.assertEqual((await self.client.get("/dashboard")).json()["items"], [])
        self.assertEqual((await self.client.get("/dashboard?hours=9999")).status_code,422)
        self.assertFalse(self.source.mock_calls)

    async def test_score(self):
        sample = rows()
        for i,e in enumerate(sample):
            e["epoch"] = int(time.time())-100+i
        self.source.evidence.return_value = sample
        scan(self.path, self.source)
        risk = (await self.client.get("/incidents/1/risk")).json()
        item = (await self.client.get("/dashboard")).json()["items"][0]
        self.assertEqual(item["score"], risk["score"])
        self.assertEqual(item["origin"], "direct")
        self.source.evidence.assert_called_once()

    async def test_bounded_and_redacted(self):
        now = int(time.time())
        self.source.fired.return_value = [(str(i),"secret",now-i) for i in range(110)]
        Store(self.path).ingest(self.source)
        response = await self.client.get("/dashboard?hours=168")
        self.assertNotIn("secret", response.text)
        self.assertTrue(response.json()["truncated"])
        self.assertEqual(len(response.json()["items"]),100)
        r = await self.client.post("/copilot", json={"question":"hello", "token":"secret"})
        self.assertEqual(r.status_code,422)
        self.assertNotIn("secret",r.text)

    async def test_review_history(self):
        self.source.fired.return_value = [("a","custom",int(time.time()))]
        Store(self.path).ingest(self.source)
        headers={"Origin":"http://localhost","X-SOC-Review":"1"}
        url="/incidents/1/review"
        body=dict(revision=0,status="Investigating",note="analyst-only")
        self.assertEqual((await self.client.post(url,json=body)).status_code,403)
        for invalid in (dict(status="other"),dict(note="x"*1001),dict(revision=True)):
            response=await self.client.post(url,json={**body,**invalid},headers=headers)
            self.assertEqual(response.status_code,422)
        r=await self.client.post(url,json=body,headers=headers)
        self.assertEqual(r.status_code,200)
        self.assertEqual((await self.client.post(url,json=body,headers=headers)).status_code,409)
        body.update(revision=r.json()["revision"],status="False Positive",note="")
        self.assertEqual((await self.client.post(url,json=body,headers=headers)).status_code,200)
        Store(self.path)
        d=(await self.client.get("/incidents/1/detail")).json()
        self.assertEqual(d["reviews"]["entries"][1]["note"],"analyst-only")
        self.assertEqual(d["incident"]["status"],"False Positive")
        self.assertEqual(d["observed"],[])
        self.assertNotIn("analyst-only",(await self.client.get("/incidents/1/report")).text)
        self.assertNotIn("analyst-only",(await self.client.post("/incidents/1/analysis")).text)

    async def test_catalog_is_separate_from_evidence(self):
        rules = (await self.client.get("/rules")).json()
        self.assertEqual([r["report"][:7] for r in rules if r["live"]=="Live verified"], ["SOC-003", "SOC-006", "SOC-007"])
        self.assertEqual([r["report"][:7] for r in rules if r["live"]=="Partial"],
                         ["SOC-001","SOC-002","SOC-004","SOC-005"])
        self.assertEqual(rules[6]["severity"], 0)
        self.assertEqual(rules[6]["techniques"], [])
        self.assertIn("XML",rules[2]["limitation"])
        self.source.fired.return_value = [("trigger",rules[5]["alert"],int(time.time()))]
        Store(self.path).ingest(self.source)
        item = (await self.client.get("/dashboard")).json()["items"][0]
        self.assertEqual(item["techniques"], [])
        self.assertEqual(item["detections"], [])
