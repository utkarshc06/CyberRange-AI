"""Isolated fixtures. Only the demo launcher supplies this temporary path."""
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from .api import Store, create_app
from .evidence import scan


class Synthetic:
    def evidence(self):
        now = int(time.time())
        rows = []

        def add(index, seconds, **fields):
            rows.append(dict(index=index, epoch=now-seconds, event_id=f"{len(rows)+1:032x}", **fields))

        for n in range(6):
            add("linux", 830-n, host="demo-linux", auth="Failed password",
                peer="192.0.2.10", account="demo")
        add("linux", 810, host="demo-linux", auth="Accepted publickey",
            peer="192.0.2.10", account="demo")
        for n, name in enumerate(("whoami", "ipconfig", "tasklist", "systeminfo", "powershell")):
            add("main", 500-n, host="demo-windows", User="demo", EventCode=1,
                proc=name+".exe", ps_flag=int(name=="powershell"))
        for n in range(20):
            add("suricata", 380-n, proto="TCP", src_ip="192.0.2.11", dest_ip="192.0.2.12",
                dest_port=1000+n)
        for n in range(5):
            add("web_security", 180-n, host="demo-web", client="192.0.2.13")
        add("suricata", 60, sig=1000001, src_ip="192.0.2.14", dest_ip="192.0.2.15")
        return rows


@contextmanager
def demo_app():
    with TemporaryDirectory(prefix="cyberrange-demo-") as folder:
        path = Path(folder)/"synthetic.db"
        Store(path)
        stats = scan(path, Synthetic(), cache={})
        yield create_app(None, path, demo_stats=stats)

