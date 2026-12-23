"""Explicit loopback check using only fixed guide entries and synthetic counts."""
import asyncio

from .analysis import GUIDE, prioritize
from .providers import Ollama, QWEN_MODEL


async def check():
    packet = []
    findings = []
    for number in (1, 2):
        behavior, _, first, second, *_ = GUIDE[number]
        checks = [first, second]
        packet.append(dict(id=number, behavior=behavior, count=5, checks=checks, span_seconds=60))
        findings.append(dict(rule="synthetic", technical=behavior, count=5, checks=checks))
    result = dict(incident_id=0, risk={"assessment": "synthetic"}, findings=findings)
    selection = await Ollama(QWEN_MODEL).select(packet, timeout=60)
    prioritize(result, packet, selection)


if __name__ == "__main__":
    try:
        asyncio.run(check())
    except Exception:
        raise SystemExit("Local Qwen check failed. Check Ollama and the installed qwen3:4b tag.") from None
    print("Local qwen3:4b passed synthetic selection validation.")
