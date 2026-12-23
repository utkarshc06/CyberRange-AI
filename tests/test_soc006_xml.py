"""Synthetic XML and exported rows. No provider calls or live database."""

import re

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from backend.analysis import facts
from backend.api import Store
from backend.evidence import ingestion_delay, investigation, persist, scan
from backend.intelligence import assess, detect, normalize
from backend.lab_review import mark_discovery
from backend.queries import SYSMON_EVIDENCE
from backend.reports import report
from backend.validate_live import discovery_sequence
from backend.splunk_client import SplunkClient


def fixture(n, name):
    return dict(index="main", host="forwarder", Computer="LAB", epoch=1700000000+n,
                EventCode="1", soc_event="1", discovery="1", proc=name+".exe",
                soc_record=str(n+100), soc_utc=f"2023-11-14 22:13:{20+n}.100",
                event_id=f"{n:032x}")


class XmlDiscovery(unittest.TestCase):
    def setUp(self):
        self.sample = [fixture(n, name) for n, name in
                       enumerate(("hostname", "whoami", "systeminfo"))]

    def test_ingestion_delay_is_aggregate_only(self):
        self.assertIn("indexed_epoch=_indextime+0", SYSMON_EVIDENCE)
        self.assertIn("| table epoch indexed_epoch event_id", SYSMON_EVIDENCE)
        rows = [dict(self.sample[0], indexed_epoch=value) for value in
                ("1700000001.5", 1700000004, "nan", None, 1699999999)]
        self.assertEqual(ingestion_delay(rows + self.sample),
                         dict(samples=2, negative=1, median_seconds=2.75, max_seconds=4))
        self.assertIsNone(ingestion_delay(self.sample)["median_seconds"])
        self.assertNotIn("indexed_epoch", normalize(rows[0]))

    def test_production_request(self):
        client = SplunkClient.__new__(SplunkClient)
        client._post = Mock(return_value=[])
        client.evidence()
        client._post.assert_called_once_with(dict(search=SYSMON_EVIDENCE, earliest_time="-15m",
                                                latest_time="now", max_time=20, output_mode="json"))
        self.assertIn('sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"', SYSMON_EVIDENCE)
        self.assertIn("soc_event=1", SYSMON_EVIDENCE)
        self.assertIn('event_id=md5(index.": "._cd.": "._raw)', SYSMON_EVIDENCE)
        self.assertEqual(SYSMON_EVIDENCE.count("| head 300"), 1)
        self.assertLess(SYSMON_EVIDENCE.index("eval discovery"), SYSMON_EVIDENCE.index("| head"))
        self.assertNotIn("| stats", SYSMON_EVIDENCE)
        self.assertNotIn("_raw", SYSMON_EVIDENCE.split("| table")[-1])

    def test_production_rex_patterns(self):
        # Exercise the actual capture patterns on synthetic XML in both quote styles.
        patterns = re.findall(r'^\| rex field=_raw "(.*soc_.*)"$', SYSMON_EVIDENCE, re.M)
        self.assertEqual(len(patterns), 5)
        for quote in ("'", '"'):
            xml = (r"<Event><System><EventID>1</EventID><EventRecordID>100</EventRecordID>"
                   r"<Computer>LAB</Computer></System><EventData>"
                   r"<Data Name='ParentImage'>C:\Windows\parent.exe</Data>"
                   r"<Data Name='Image'>C:\Windows\System32\WHOAMI.EXE</Data>"
                   r"<Data Name='UtcTime'>2023-11-14 22:13:20.100</Data></EventData></Event>")
            fields = {}
            for p in patterns:
                fields.update(re.search(p.replace("(?<soc_", "(?P<soc_"),
                                        xml.replace("'",quote)).groupdict())
            self.assertEqual(fields["soc_image"].split("\\")[-1].lower(), "whoami.exe")
            self.assertEqual(fields["soc_record"], "100")
            self.assertEqual(fields["soc_event"], "1")
            self.assertEqual(fields["soc_host"], "LAB")
            self.assertEqual(fields["soc_utc"], "2023-11-14 22:13:20.100")

    def test_xml_contract(self):
        e = normalize(self.sample[0])
        self.assertEqual(e["key"], self.sample[0]["event_id"])
        self.assertEqual(e["host"], "lab")
        self.assertEqual(e["sysmon_event_id"],1)
        self.assertEqual(e["record_id"],"100")
        self.assertEqual(e["sysmon_utc"],"2023-11-14T22:13:20.100000+00:00")
        self.assertIsNone(normalize(dict(self.sample[0],soc_event="3")))
        self.assertIsNone(normalize(dict(self.sample[0],proc="unrelated.exe")))
        for name in ("systeminfo","hostname","whoami","ipconfig","net","tasklist"):
            self.assertEqual(normalize(fixture(0,name))["kind"],name)
            self.assertIn('"'+name+'.exe"',SYSMON_EVIDENCE.split("eval discovery=")[1].splitlines()[0])

    def test_validation_requires_native_group(self):
        events = list(map(normalize, self.sample))
        self.assertTrue(discovery_sequence(events))
        events[-1]["host"] = "other"
        self.assertFalse(discovery_sequence(events))
        events[-1]["host"] = "lab"
        events[-1]["ts"] = events[0]["ts"]+300
        self.assertFalse(discovery_sequence(events))

    def test_host_time_distinctness(self):
        first, second, third = self.sample
        for modified in [dict(third,Computer="other"),dict(third,epoch=first["epoch"]+300),
                         dict(third,proc=first["proc"]),dict(third,soc_event="5")]:
            self.assertFalse(detect([first,second,modified])[0])
        self.assertEqual(detect([first,second,dict(third,epoch=first["epoch"]+299)])[0][0][0],6)

    def test_replay_cannot_extend_window(self):
        first, second, third = self.sample
        late = dict(first, event_id="e"*32, epoch=first["epoch"]+301)
        rows = [late, dict(second, epoch=late["epoch"]), dict(third, epoch=late["epoch"]), first]
        self.assertFalse(detect(rows)[0])
        self.assertFalse(discovery_sequence(list(map(normalize, rows))))
        for change in (dict(soc_record="900"), dict(soc_record=""),
                       dict(soc_utc="2023-11-14 22:18:21.100"), dict(soc_utc="")):
            self.assertTrue(detect([dict(late, **change), *rows[1:]])[0])

    def test_native_counts_keep_fingerprints_and_original_trigger(self):
        path = Path(self.enterContext(TemporaryDirectory()))/"temp.db"
        store = Store(path)
        late = dict(self.sample[0], event_id="e"*32, epoch=self.sample[0]["epoch"]+400)
        hits, logins = detect([late, *self.sample])
        self.assertEqual(persist(path, hits, logins, 300), (1, 4))
        item = store.read()[0]
        self.assertEqual(item["triggered"], self.sample[-1]["epoch"])
        data = investigation(path, item)
        result, packet = facts(data)
        self.assertEqual(len(data["observed"]), 4)
        self.assertEqual(data["risk"]["indexed_comparison"]["factors"]["frequency"]["points"], 12)
        self.assertEqual(data["risk"]["factors"]["frequency"]["points"], 8)
        self.assertIn("Indexed scoring", report(data))
        self.assertEqual(result["findings"][0]["count"], 3)
        self.assertEqual(packet[0]["count"], 3)
        self.assertEqual(packet[0]["span_seconds"], 2)

    def test_native_risk_is_replay_invariant(self):
        events = list(map(normalize, self.sample))
        original = assess(events)
        replay = assess(events + [dict(events[0], key=f"{i+100:032x}") for i in range(8)])
        comparison = replay.pop("indexed_comparison")
        self.assertEqual(replay, original)
        self.assertGreater(comparison["score"], original["score"])

    def test_risk_keeps_incomplete_and_distinct_records(self):
        events = list(map(normalize, self.sample))
        for change in (dict(host="other"), dict(record_id="999"), dict(sysmon_utc=None),
                       dict(record_id=None), dict(kind="net")):
            risk = assess(events + [dict(events[0], key="f"*32, **change)])
            self.assertEqual(risk["factors"]["frequency"]["points"], 12)
            self.assertNotIn("indexed_comparison", risk)

    def test_export_counts_exclude_cache_and_incomplete_identities(self):
        path = Path(self.enterContext(TemporaryDirectory()))/"temp.db"
        store = Store(path)
        source = Mock()
        source.evidence.return_value = [*self.sample, dict(self.sample[0], event_id="e"*32),
                                        dict(fixture(7, "net"), soc_record="")]
        stats = scan(path, source, cache={})
        self.assertEqual((stats["rows"], stats["unique_candidates"]), (5, 5))
        self.assertEqual((stats["native_rows"], stats["unique_native"], stats["native_duplicates"]),
                         (4, 3, 1))
        self.assertEqual(investigation(path, store.read()[0])["event_counts"],
                         dict(indexed=5, native_rows=4, unique_native=3, native_duplicates=1))

    def test_restart_replay_and_isolated_copy(self):
        path = Path(self.enterContext(TemporaryDirectory()))/"temp.db"
        store = Store(path)
        persist(path, *detect(self.sample), 300)
        item = store.read()[0]
        ids = [(e["record_id"], e["kind"], e["sysmon_utc"]) for e in map(normalize, self.sample)]
        mark_discovery(path, item["id"], "lab", ids)
        Store(path)
        source = Mock()
        source.evidence.return_value = [dict(self.sample[0], epoch=self.sample[0]["epoch"]+900,
                                             event_id="f"*32)]
        stats = scan(path, source)
        self.assertEqual((stats["matches"], stats["new_observations"]), (0, 1))
        copies = [dict(row, event_id=f"{i+50:032x}", epoch=row["epoch"]+900)
                  for i, row in enumerate(self.sample)]
        self.assertEqual(persist(path, *detect(copies), 300), (0, 3))
        self.assertEqual(persist(path, *detect(copies), 300), (0, 0))
        self.assertEqual(store.read(), [item])
        data = investigation(path, item)
        self.assertEqual(len(data["observed"]), 7)
        self.assertTrue(all(e["authorized_lab"] for e in data["observed"]))

    def test_old_execution_cannot_complete_new_group(self):
        path = Path(self.enterContext(TemporaryDirectory()))/"temp.db"
        store = Store(path)
        persist(path, *detect(self.sample), 300)
        late = [dict(row, event_id=f"{i+50:032x}", epoch=row["epoch"]+900)
                for i, row in enumerate([self.sample[0], fixture(4,"net"), fixture(5,"tasklist")])]
        self.assertEqual(persist(path, *detect(late), 300), (0, 1))
        self.assertEqual(len(store.read()), 1)
        fresh = dict(fixture(6, "ipconfig"), epoch=late[0]["epoch"]+6)
        self.assertEqual(persist(path, *detect([*late, fresh]), 300), (1, 3))
        self.assertEqual(len(store.read()), 2)

    def test_lab_attribution_is_exact_and_idempotent(self):
        path = Path(self.enterContext(TemporaryDirectory()))/"temp.db"
        store = Store(path)
        sample = self.sample+[dict(self.sample[0],event_id="e"*32)]
        self.assertEqual(persist(path,*detect(sample),300),(1,4))
        self.assertEqual(persist(path,*detect(sample),300),(0,0))
        item = store.read()[0]
        before = investigation(path,item)
        ids = [(e["record_id"],e["kind"],e["sysmon_utc"]) for e in map(normalize,self.sample)]
        with self.assertRaises(ValueError):
            mark_discovery(path,item["id"],"wrong",ids)
        self.assertEqual(mark_discovery(path,item["id"],"lab",ids),4)
        self.assertEqual(mark_discovery(path,item["id"],"lab",ids),0)
        after = investigation(path,item)
        self.assertEqual(before["risk"]["score"],after["risk"]["score"])
        self.assertIn("Authorized lab validation",report(after))
        self.assertIn("3 distinct Sysmon records",report(after))
        self.assertEqual({t["id"] for t in after["risk"]["techniques"]},{"T1082","T1033"})
        later = sample+[dict(sample[1],event_id="d"*32)]
        self.assertEqual(persist(path,*detect(later),300),(0,1))
        self.assertTrue(all(e["authorized_lab"] for e in investigation(path,item)["observed"]))
        persist(path,*detect(later+[fixture(4,"tasklist")]),300)
        mixed = investigation(path,item)
        self.assertNotIn("Authorized lab validation",mixed["risk"]["assessment"])
        self.assertEqual(sum(e["authorized_lab"] for e in mixed["observed"]),5)



