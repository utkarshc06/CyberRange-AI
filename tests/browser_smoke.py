"""Explicit browser smoke test, with a temporary DB and no external requests."""
from contextlib import closing, ExitStack
from backend.demo import demo_app
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from unittest.mock import Mock

import uvicorn

from backend.api import create_app
from backend.evidence import scan
from .test_intelligence import rows


def run(demo=False):
    os.environ["SOC_PROVIDER"] = "none"
    with tempfile.TemporaryDirectory() as folder, closing(socket.socket()) as sock, ExitStack() as stack:
        sock.bind(("127.0.0.1", 0))
        source = Mock()
        source.fired.return_value = []
        path = Path(folder)/"smoke.db"
        app = create_app(source, path)
        sample = rows()
        for i, row in enumerate(sample):
            row["epoch"] = int(time.time())-3600+i
        source.evidence.return_value = sample
        scan(path, source)
        if demo:
            app = stack.enter_context(demo_app())
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning", proxy_headers=False))
        thread = threading.Thread(target=server.run, kwargs={"sockets":[sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(.05)
            subprocess.run(["node","frontend/smoke.mjs",str(sock.getsockname()[1]), "demo" if demo else "fixture"],
                           check=True, timeout=60)
        finally:
            server.should_exit = True
            thread.join(5)


if __name__ == "__main__":
    run()
    run(True)

