"""Offline SOC-003 XML contract. No command execution or external systems."""
import re
import unittest

from backend.intelligence import detect, normalize
from backend.queries import SYSMON_EVIDENCE


class PowerShellXml(unittest.TestCase):
    def test_extraction_contract(self):
        self.assertIn('xml_ps=if(soc_xml=1 AND soc_event=1 AND in(soc_proc,"powershell.exe","pwsh.exe")', SYSMON_EVIDENCE)
        self.assertIn('ps_flag=if(soc_xml=1,xml_ps,ps_flag)', SYSMON_EVIDENCE)
        self.assertIn('discovery=1 OR xml_ps=1', SYSMON_EVIDENCE)
        self.assertIn('| fields - ps_xml_line', SYSMON_EVIDENCE)
        export = SYSMON_EVIDENCE.split('| table ')[-1]
        for name in ('ps_xml_line','CommandLine','_raw','ParentImage'):
            self.assertNotIn(name, export)

    def test_exact_xml_fields_and_markers(self):
        def capture(field, text):
            pattern = next(p for p in re.findall(r'^\| rex field=_raw "(.*)"$', SYSMON_EVIDENCE, re.M)
                           if '(?<'+field+'>' in p)
            match = re.search(pattern.replace('(?<'+field+'>', '(?P<'+field+'>'),text)
            return match[field] if match else None

        marker = re.search(r'match\(ps_xml_line,"([^"]+)"\)', SYSMON_EVIDENCE)
        self.assertIsNotNone(marker)
        for quote in ("'", '"'):
            parents = "<Data Name='ParentImage'>pwsh.exe</Data><Data Name='ParentCommandLine'>EncodedCommand</Data>".replace("'",quote)
            self.assertIsNone(capture('ps_xml_line',parents))
            self.assertIsNone(capture('soc_image',parents))
            for line, expected in [('plain',False),('fenced',False),(' -enc ',True),
                                   ('EncodedCommand',True),('FromBase64String',True)]:
                xml = parents + ("<Data Name='Image'>pwsh.exe</Data><Data Name='CommandLine'>"
                                 + line + "</Data>").replace("'",quote)
                self.assertEqual(capture('soc_image',xml),'pwsh.exe')
                self.assertEqual(bool(re.search(marker[1],capture('ps_xml_line',xml))),expected)

    def test_normalized_process_contract(self):
        base = dict(index="main",host="fixture",epoch=1000,event_id="f"*32,
                    EventCode="1",ps_flag="1",proc="powershell.exe",discovery="0")
        for proc in ("powershell.exe","pwsh.exe"):
            sample = dict(base,proc=proc)
            self.assertEqual(detect([sample])[0][0][0],3)
            self.assertNotIn("CommandLine",normalize(sample))
        for change in (dict(EventCode="3"),dict(ps_flag="0"),dict(proc="other.exe"),
                       dict(proc="",ParentImage="pwsh.exe"),dict(discovery="1")):
            self.assertFalse(detect([dict(base,**change)])[0])
