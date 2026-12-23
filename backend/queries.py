INDEXES = ("main", "linux", "suricata", "web_security")
EVENT_COUNTS = (
    "search (" + " OR ".join(f"index={name}" for name in INDEXES)
    + ") | stats count by index"
)

SYSMON_EVIDENCE = r'''search ((index=main (EventCode=1 OR EventCode=4624 OR EventCode=4625 OR sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational")) OR (index=linux ("Failed password" OR "Accepted password" OR "Accepted publickey")) OR (index=suricata ("TCP" OR "1000001")) OR (index=web_security "401" "POST" "/rest/user/login"))
| rex field=_raw "sshd[^\r\n]*?: (?<auth>Failed password|Accepted password|Accepted publickey) for (?:invalid user )?(?<account>\S+) from (?<peer>[\da-fA-F:.]+)"
| rex field=_raw "^(?<client>[\da-fA-F:.]+) .*?\x22POST /rest/user/login HTTP/[\d.]+\x22 401 "
| eval ps_flag=if(match(CommandLine,"(?i)(EncodedCommand|(^|\s)-enc(\s|$)|FromBase64String)"),1,0), proc=lower(replace(Image,"^.*[\\\\/]","")), sig='alert.signature_id'
| rex field=_raw "(?i)<EventID[^>]*>(?<soc_event>[0-9]+)</EventID>"
| rex field=_raw "(?i)<EventRecordID>(?<soc_record>[0-9]+)</EventRecordID>"
| rex field=_raw "(?i)<Computer>(?<soc_host>[^<]+)</Computer>"
| rex field=_raw "(?i)<Data\s+Name=['\x22]Image['\x22][^>]*>(?<soc_image>[^<]+)"
| rex field=_raw "(?i)<Data\s+Name=['\x22]UtcTime['\x22][^>]*>(?<soc_utc>[0-9 .:-]+)"
| rex field=_raw "(?i)<Data\s+Name=['\x22]CommandLine['\x22][^>]*>(?<ps_xml_line>[^<]+)"
| eval soc_xml=if(index="main" AND sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",1,0), soc_proc=lower(replace(trim(soc_image),"^.*[\\\\/]",""))
| eval discovery=if(soc_xml=1 AND soc_event=1 AND in(soc_proc,"hostname.exe","whoami.exe","systeminfo.exe","ipconfig.exe","net.exe","tasklist.exe"),1,0)
| eval xml_ps=if(soc_xml=1 AND soc_event=1 AND in(soc_proc,"powershell.exe","pwsh.exe") AND match(ps_xml_line,"(?i)(EncodedCommand|(^|\s)-enc(\s|$)|FromBase64String)"),1,0)
| fields - ps_xml_line
| eval ps_flag=if(soc_xml=1,xml_ps,ps_flag), proc=if(discovery=1 OR xml_ps=1,soc_proc,proc), EventCode=if(discovery=1 OR xml_ps=1,1,EventCode), Computer=if(discovery=1 OR xml_ps=1,coalesce(soc_host,Computer,host),Computer)
| where (index="main" AND (EventCode=4624 OR EventCode=4625 OR (EventCode=1 AND ((discovery=1 OR (soc_xml=0 AND in(proc,"systeminfo.exe","hostname.exe","whoami.exe","ipconfig.exe","net.exe","tasklist.exe"))) OR (in(proc,"powershell.exe","pwsh.exe") AND ps_flag=1))))) OR (index="linux" AND isnotnull(auth)) OR (index="suricata" AND ((proto="TCP" AND isnotnull(dest_port)) OR sig=1000001)) OR (index="web_security" AND isnotnull(client))
| head 300
| eval epoch=_time+0, indexed_epoch=_indextime+0, event_id=md5(index.": "._cd.": "._raw)
| table epoch indexed_epoch event_id index host Computer User TargetUserName IpAddress EventCode proc ps_flag auth account peer client src_ip dest_ip dest_port proto sig discovery soc_record soc_utc soc_event xml_ps'''

# Compatibility name for existing callers.
EVIDENCE = SYSMON_EVIDENCE

# Count records indexed during the last 15 minutes, bounded to recent event time.
INGESTION = (
    "search (" + " OR ".join(f"index={name}" for name in INDEXES)
    + ") _index_earliest=-15m _index_latest=now | stats count by index"
)

# Sysmon format adapters. Read only structured event fields, never parent images.
SYSMON_FIELDS = r'''| rex field=_raw "(?i)<EventID[^>]*>(?<xml_id>[0-9]+)</EventID>"
| rex field=_raw "(?im)^(?:EventCode|EventID)[=:]\s*(?<text_id>[0-9]+)"
| rex field=_raw "(?i)<Data\s+Name=['\x22]Image['\x22][^>]*>(?<xml_image>[^<]+)"
| rex field=_raw "(?im)^Image:\s*(?<text_image>[^\r\n]+)"
| rex field=_raw "(?i)<Computer>(?<xml_host>[^<]+)"
| rex field=_raw "(?im)^ComputerName=(?<text_host>[^\r\n]+)"
| rex field=_raw "(?im)(?:^UtcTime:\s*|<Data\s+Name=['\x22]UtcTime['\x22]>)(?<sys_utc>[0-9 .:-]+)"
| eval is_sysmon=if(match(source,"(?i)sysmon") OR match(_raw,"(?i)Microsoft-Windows-Sysmon"),1,0), fmt=case(isnotnull(xml_id),"xml",isnotnull(text_id),"rendered",true(),"other")
| eval win_id=coalesce(xml_id,text_id,EventCode,EventID), win_host=coalesce(xml_host,text_host,Computer,ComputerName,host), win_image=coalesce(xml_image,text_image,Image)
| eval win_proc=lower(replace(trim(win_image),"^.*[\\\\/]",""))'''

SYSMON_PROFILE = r'''search index=main _index_earliest=-30m _index_latest=now (source=*Sysmon* OR "Microsoft-Windows-Sysmon" OR EventCode=1 OR EventID=1 OR "Process Create")
| head 3000
''' + SYSMON_FIELDS + r'''
| eval server=now(), epoch=_time+0, indexed=_indextime+0, old_proc=lower(replace(Image,"^.*[\\\\/]","")), old_match=if(EventCode=1 AND isnotnull(old_proc),1,0)
| eval category=case(is_sysmon=0,"other",win_id=1,"process",true(),"sysmon")
| eval candidate=if(in(win_proc,"systeminfo.exe","hostname.exe","whoami.exe","ipconfig.exe","net.exe","tasklist.exe"),win_proc,"other")
| stats count max(epoch) as newest max(indexed) as last_index max(server) as server latest(sys_utc) as utc_sample latest(EventCode) as code_sample latest(EventID) as id_sample latest(win_host) as computer sum(old_match) as old_extracted count(win_proc) as extracted by index host sourcetype fmt category candidate
| head 100'''

