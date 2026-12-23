"""Synthetic observations only. No live connections."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import httpx

from backend.api import Store, create_app
from backend.evidence import persist, scan, investigation
from backend.intelligence import detect, assess, RULES, ALERTS
from backend.splunk_client import SplunkError, parse_evidence


def rows(n=5, index="linux", **fields):
    base = dict(index=index, host="lab", auth="Failed password", peer="192.0.2.1",
                account="alice", client="192.0.2.1", EventCode="4625",
                src_ip="192.0.2.1", dest_ip="192.0.2.2", proto="TCP")
    base.update(fields)
    return [dict(base, epoch=1000+i, event_id=f"{i:032x}") for i in range(n)]


class Rules(unittest.TestCase):
    def test_auth_thresholds(self):
        for index, rule, span in [("linux",1,900), ("main",4,300), ("web_security",5,300)]:
            sample = rows(index=index)
            self.assertFalse(detect(sample[:4] + sample[:1])[0])
            sample[-1]["epoch"] = 1000 + span - 1
            self.assertEqual(detect(sample)[0][0][0], rule)
            sample[-1]["epoch"] += 1
            self.assertFalse(detect(sample)[0])

    def test_grouping(self):
        for index, field in [("linux","peer"), ("main","host"), ("web_security","client")]:
            sample = rows(index=index)
            sample[0][field] = "192.0.2.3"
            self.assertFalse(detect(sample)[0])

    def test_ports(self):
        sample = rows(20, "suricata")
        for i, row in enumerate(sample):
            row["dest_port"] = i+1
        self.assertEqual(detect(sample)[0][0][0], 2)
        for change in [dict(proto="UDP"), dict(dest_port=1), dict(dest_ip="192.0.2.4")]:
            self.assertFalse(detect(sample[:-1]+[dict(sample[-1], **change)])[0])

    def test_discovery(self):
        sample = rows(6, "main", EventCode=1)
        for row, name in zip(sample, ("net","hostname","whoami","tasklist","ipconfig","systeminfo")):
            row["proc"] = name+".exe"
        self.assertFalse(detect(sample[:2])[0])
        rule, events = detect(sample)[0][0]
        self.assertEqual(rule, 6)
        self.assertEqual({t["id"] for t in assess(events)["techniques"]},
                         {"T1033","T1057","T1016","T1082"})

    def test_powershell(self):
        sample = rows(1, "main", EventCode=1, proc="powershell.exe")
        self.assertFalse(detect(sample)[0])
        sample[0]["ps_flag"] = "1"
        self.assertEqual(detect(sample)[0][0][0], 3)

    def test_validation(self):
        sample = rows(1, "suricata", sig="1000001")
        rule, events = detect(sample)[0][0]
        self.assertEqual(rule, 7)
        risk = assess(events)
        self.assertEqual((risk["score"], risk["techniques"]), (0, []))

    def test_risk(self):
        events = detect(rows())[0][0][1]
        risk = assess(events)
        self.assertEqual(risk["score"], sum(f["points"] for f in risk["factors"].values()))
        self.assertEqual(risk["techniques"][0]["id"], "T1110.001")
        events[0]["user"] = "another"
        self.assertEqual(assess(events)["techniques"], [])
        self.assertLessEqual(assess(events*100)["score"], 100)

    def test_export(self):
        good = json.dumps(dict(result=rows()[0]))
        self.assertEqual(parse_evidence(good), rows()[:1])
        for bad in ["bad", '{"messages":[{"type":"WARN"}]}', (good+"\n")*301]:
            with self.assertRaises(SplunkError):
                parse_evidence(bad)


class Persistence(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))/"db"
        self.store = Store(self.path)
        self.source = Mock()
        self.sample = rows(6)
        self.sample[-1]["auth"] = "Accepted password"
        self.source.evidence.return_value = self.sample

    def test_cooldown(self):
        self.assertEqual(scan(self.path, self.source)["created"], 1)
        with self.assertRaises(SplunkError):
            scan(self.path, self.source)
        self.source.evidence.assert_called_once()

    def test_overlap(self):
        data = detect(self.sample)
        self.assertEqual(persist(self.path, *data, 300), (1,6))
        self.assertEqual(persist(self.path, *data, 300), (0,0))
        self.assertEqual(len(Store(self.path).read()), 1)
        result = investigation(self.path, self.store.read()[0])
        self.assertEqual(result["inferred_links"][0]["seconds"], 1)
        self.assertEqual(result["observed"][-1]["kind"], "login")

    def test_window(self):
        self.sample[-1]["epoch"] += 10
        self.assertEqual(persist(self.path, *detect(self.sample), 5), (1,5))

    async def test_routes(self):
        scan(self.path, self.source)
        app = create_app(self.source, self.path)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://localhost") as client:
            self.assertEqual(len((await client.get("/rules")).json()), 7)
            self.assertEqual((await client.get("/detections")).json()[0]["rule"], RULES[1])
            for route in ("detail", "risk", "correlations"):
                self.assertEqual((await client.get("/incidents/1/"+route)).status_code, 200)
            self.assertEqual((await client.get("/detections?limit=201")).status_code, 422)

    def test_fired(self):
        self.source.fired.return_value = [("job", ALERTS[3], 123)]
        self.store.ingest(self.source)
        result = investigation(self.path, self.store.read()[0])
        self.assertEqual(result["origin"], "fired")
        self.assertIsNone(result["risk"]["score"])
        self.assertFalse(result["risk"]["techniques"])


    def test_upgrade_legacy_database(self):
        import sqlite3
        from contextlib import closing
        path = self.path.with_name("legacy")
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("""CREATE TABLE incidents (id INTEGER PRIMARY KEY, sid TEXT,
                        rule TEXT, triggered INTEGER, status TEXT DEFAULT 'open',
                        UNIQUE(sid, rule, triggered))""")
            db.execute("INSERT INTO incidents(sid,rule,triggered) VALUES('old','legacy',15)")
        self.assertEqual(Store(path).read(), Store(path).read())
        self.assertEqual(Store(path).read()[0]["rule"], "legacy")

    def test_mixed_sources(self):
        web = rows(5, "web_security")
        for i, row in enumerate(web):
            row.update(event_id=f"{100+i:032x}", host="other")
        self.assertEqual(persist(self.path, *detect(rows()+web), 300), (1,10))
        result = investigation(self.path, self.store.read()[0])
        self.assertEqual(result["inferred_links"][0]["shared"], ["src"])
        self.assertEqual(result["risk"]["factors"]["corroboration"]["points"], 10)

    def test_unrelated_login(self):
        self.sample[-1]["account"] = "bob"
        self.assertEqual(persist(self.path, *detect(self.sample), 300), (1,5))

    def test_separate_validation(self):
        validation = rows(1, "suricata", sig=1000001)
        validation[0]["event_id"] = "f"*32
        self.assertEqual(persist(self.path, *detect(rows()+validation), 300), (2,6))

    def test_invalid_sample_is_atomic(self):
        self.sample[-1]["epoch"] = "bad"
        with self.assertRaises(SplunkError):
            scan(self.path, self.source)
        self.assertEqual(self.store.read(), [])

    def test_web_throttle(self):
        sample = rows(5, "web_security")
        persist(self.path, *detect(sample), 10)
        for i, row in enumerate(sample):
            row.update(epoch=1200+i, event_id=f"{100+i:032x}")
        self.assertEqual(persist(self.path, *detect(sample), 10), (0,5))

    def test_login_alone(self):
        self.assertEqual(persist(self.path, *detect(self.sample[-1:]), 300), (0,0))

    async def test_report_and_timeline(self):
        for event in self.sample:
            event.update(_raw="SECRET", CommandLine="SECRET", password="SECRET")
        scan(self.path, self.source)
        app = create_app(self.source, self.path)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://localhost") as client:
            url = "/incidents/1/"
            page = (await client.get(url+"timeline?offset=4&limit=2")).json()
            self.assertEqual([e["ts"] for e in page], [1004,1005])
            response = await client.get(url+"report")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertIn("T1110.001", response.text)
            self.assertIn("Inferred relationships", response.text)
            self.assertIn("login", response.text)
            self.assertNotIn("SECRET", response.text)
            self.assertNotIn(b"SECRET", self.path.read_bytes())
            self.assertEqual(response.text, (await client.get(url+"report")).text)
            self.assertEqual((await client.get(url+"timeline?offset=-1")).status_code, 422)
            self.assertEqual((await client.get("/incidents/999/report")).status_code, 404)
        self.source.evidence.assert_called_once()

    async def test_fired_only_timeline(self):
        self.source.fired.return_value = [("private_sid", ALERTS[7], 123)]
        self.store.ingest(self.source)
        app = create_app(self.source, self.path)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://localhost") as client:
            timeline = (await client.get("/incidents/1/timeline")).json()
            self.assertEqual(timeline[0]["kind"], "fired")
            text = (await client.get("/incidents/1/report")).text
            self.assertIn("Lab validation", text)
            self.assertIn("Unscored", text)
            self.assertNotIn("private_sid", text)
