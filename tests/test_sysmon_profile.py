"""Synthetic only. The diagnostic must never dispatch or populate a detection."""
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock

from backend.intelligence import detect, normalize
from backend.queries import SYSMON_PROFILE, EVIDENCE
from backend.splunk_client import SplunkClient, SplunkError, parse_evidence
from backend.sysmon_profile import profile


class FormatTests(unittest.TestCase):
    def test_fixed_profile_and_unchanged_detection(self):
        client = SplunkClient.__new__(SplunkClient)
        client._post = Mock(return_value=[])
        client.sysmon_profile()
        client._post.assert_called_once_with(dict(search=SYSMON_PROFILE, earliest_time="-7h",
            latest_time="+7h", output_mode="json", max_time=20))
        self.assertIn("_index_earliest=-30m", SYSMON_PROFILE)
        self.assertIn("head 3000", SYSMON_PROFILE)
        client.evidence()
        args = client._post.call_args.args[0]
        self.assertEqual(args["search"], EVIDENCE)
        self.assertEqual(args["earliest_time"], "-15m")
        self.assertNotIn("xml_id", args["search"])

    def test_profile_result_limit(self):
        with self.assertRaises(SplunkError):
            parse_evidence('{"result":{"index":"main"}}\n'*101,limit=100)

    def test_summary_omits_raw_content(self):
        r = dict(index="main", host="test", computer="test", fmt="xml", category="process",
                 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
                 candidate="hostname.exe", server="2000", newest="1990", last_index="1992",
                 count="1", extracted="1", old_extracted="0", _raw="DO_NOT_EMIT")
        out = io.StringIO()
        with redirect_stdout(out):
            profile([r],1999.8,2000.1)
        self.assertNotIn("DO_NOT_EMIT",out.getvalue())
        self.assertIn(r["sourcetype"],out.getvalue())
        self.assertIn("old/new extracted 0 1",out.getvalue())

    def test_soc006_local_contract(self):
        records = [dict(index="main", host="endpoint", Computer="ENDPOINT",
                        event_id=f"{n:032x}", epoch=1000+n, EventCode="1", proc=image)
                   for n,image in enumerate(("hostname.exe","whoami.exe","systeminfo.exe"))]
        self.assertEqual(detect(records)[0][0][0],6)
        self.assertEqual(normalize(records[0])["host"],"endpoint")
        missing = dict(records[0], EventID=1)
        del missing["EventCode"]
        self.assertIsNone(normalize(missing))
        self.assertIsNone(normalize(dict(records[0], proc=r"C:\Windows\System32\hostname.exe")))
        records[-1]["epoch"] = 1300
        self.assertFalse(detect(records)[0])

