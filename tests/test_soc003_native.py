"""Synthetic XML export rows only. No provider or live collector."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from backend.api import Store
from backend.analysis import facts
from backend.evidence import investigation, persist, scan
from backend.intelligence import assess, detect, native_identity, normalize
from backend.queries import SYSMON_EVIDENCE
from backend.reports import report


def process(number, **fields):
    row = dict(index="main", Computer="Test-Endpoint", host="relay", epoch=1700001000,
               proc="pwsh.exe", EventCode="1", soc_event="1", discovery="0", xml_ps="1",
               soc_record="802", soc_utc="2023-11-14 22:30:00.123", ps_flag="1",
               event_id=f"{number:032x}")
    return row | fields


class NativePowerShell(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "events.db"
        self.store = Store(self.path)

    def test_reviewed_xml_export(self):
        fields = SYSMON_EVIDENCE.split("| table ")[-1].split()
        self.assertIn("xml_ps", fields)
        self.assertTrue({"CommandLine", "ps_xml_line", "_raw"}.isdisjoint(fields))
        event = normalize(process(1))
        self.assertEqual(native_identity(event), ("test-endpoint", "802",
                                                  "2023-11-14T22:30:00.123000+00:00", "pwsh.exe"))
        for invalid in (dict(soc_event="5"), dict(discovery="1"), dict(proc="whoami.exe"),
                        dict(ps_flag="0"), dict(EventCode="3")):
            self.assertIsNone(normalize(process(2, **invalid)))

    def test_indexed_copies_do_not_raise_risk(self):
        rows = [process(i) for i in range(3)]
        hits, logins = detect(rows)
        self.assertEqual(len(hits), 1)
        self.assertEqual(persist(self.path, hits, logins, 300), (1, 3))
        data = investigation(self.path, self.store.read()[0])
        self.assertEqual(data["event_counts"]["native_duplicates"], 2)
        self.assertEqual(len(data["observed"]), 3)
        self.assertEqual(data["risk"]["score"], assess([normalize(rows[0])])["score"])
        self.assertGreater(data["risk"]["indexed_comparison"]["score"], data["risk"]["score"])
        self.assertEqual(facts(data)[1][0]["count"], 1)
        self.assertIn("Indexed scoring", report(data))

    def test_partial_legacy_and_non_xml_are_independent(self):
        for field in [dict(xml_ps="0"), dict(soc_record=""), dict(soc_utc="invalid"),
                      dict(soc_record="0"), dict(Computer="")]:
            event = normalize(process(0, **field))
            self.assertIsNone(native_identity(event))
        legacy = process(5)
        del legacy["xml_ps"]
        self.assertIsNone(native_identity(normalize(legacy)))
        self.assertEqual(len(detect([legacy, process(6)])[0]), 2)

    def test_distinct_executions_and_basename(self):
        for change in (dict(Computer="second"), dict(proc="powershell.exe"),
                       dict(soc_record="803"), dict(soc_utc="2023-11-14 22:30:00.124")):
            self.assertEqual(len(detect([process(1),process(2, **change)])[0]), 2)

    def test_delayed_replay_after_restart(self):
        persist(self.path, *detect([process(1)]), 300)
        original = self.store.read()
        Store(self.path)
        source = Mock()
        source.evidence.return_value = [process(2, epoch=1700002000)]
        stats = scan(self.path, source)
        self.assertEqual((stats["matches"],stats["created"],stats["new_observations"]), (0,0,1))
        self.assertEqual(self.store.read(), original)
        info = investigation(self.path, original[0])
        self.assertEqual(info["event_counts"]["unique_native"], 1)
        self.assertFalse(any(e["authorized_lab"] for e in info["observed"]))

    def test_mixed_discovery_and_powershell_keep_own_rules(self):
        discovery = [process(i, xml_ps="0", discovery="1", proc=exe)
                     for i,exe in enumerate(("whoami.exe","hostname.exe","systeminfo.exe"))]
        persist(self.path,*detect([*discovery,process(5)]),300)
        self.assertEqual(persist(self.path,*detect([process(6),*discovery]),300),(0,1))
        rows = investigation(self.path,self.store.read()[0])["observed"]
        self.assertEqual(sum(e["detection"].startswith("SOC-003") for e in rows),2)
        self.assertEqual(sum(e["detection"].startswith("SOC-006") for e in rows),3)
