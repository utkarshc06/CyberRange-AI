"""Bounded local investigation intents. No generated queries or model tools."""
import asyncio
from collections import OrderedDict, deque
from contextlib import closing
from datetime import datetime, timezone
import json
import re
import sqlite3
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from .analysis import facts, prioritize, safe_ip, ref
from .providers import configured, Ollama
from .intelligence import RULES, ALERTS


class Question(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    question: str = Field(min_length=1, max_length=500)
    incident_id: int | None = Field(None, gt=0, lt=2**63)


class Engine:
    def __init__(self, demo=False):
        self.provider, self.status = (None, "demo disabled") if demo else configured()
        self.cache = OrderedDict()
        self.calls = deque()
        self.busy = False
        self.last = "untested"
        self.checked = None
        self.availability = "Unchecked"
        self.probing = False

    async def guard(self, request: Request, response: Response):
        response.headers["Cache-Control"] = "no-store"
        origin = request.headers.get("origin")
        if origin and origin != "http://" + request.headers["host"]:
            raise HTTPException(403, "Local requests only")
        now = time.monotonic()
        while self.calls and self.calls[0] <= now - 60:
            self.calls.popleft()
        if len(self.calls) >= 30:
            raise HTTPException(429, "Investigation limit reached", headers={"Retry-After": "60"})
        self.calls.append(now)

    async def analyze(self, data):
        result, packet = facts(data)
        result["inference_ms"] = None
        if not packet:
            return result
        ids = [p["id"] for p in packet]
        default = dict(order=ids, focus=ids[0], check=0)
        result["reason"] = self.status
        key = json.dumps(packet)
        cached = self.cache.get(key)
        if self.provider and ids != [7]:
            if cached and cached[0] > time.monotonic():
                choice = cached[1]
                if choice:
                    prioritize(result, packet, choice)
                    result.update(mode="ai-prioritized", provider=self.provider.name, reason="cached")
                    return result
                result["reason"] = "provider unavailable or invalid"
            elif self.busy:
                result["reason"] = "provider busy"
            else:
                self.busy = True
                choice = None
                started = time.monotonic()
                try:
                    deadline = Ollama.request_timeout + 3 if isinstance(self.provider, Ollama) else 13
                    async with asyncio.timeout(deadline):
                        selected = await self.provider.select(packet)
                    prioritize(result, packet, selected)
                    choice = selected
                    self.last = "success"
                    result.update(mode="ai-prioritized", provider=self.provider.name, reason="validated")
                except Exception:
                    self.last = result["reason"] = "provider unavailable or invalid"
                finally:
                    self.busy = False
                    result["inference_ms"] = round((time.monotonic()-started)*1000)
                    if isinstance(self.provider, Ollama):
                        self.checked = int(time.time())
                        self.availability = "Inference verified" if choice else "Inference failed"
                self.cache[key] = (time.monotonic() + (300 if choice else 30), choice)
                if len(self.cache) > 64:
                    self.cache.popitem(last=False)
                if choice:
                    return result
        if ids == [7]:
            result["reason"] = "lab validation"
        prioritize(result, packet, default)
        return result


def overview(path, today, iid=None):
    now = datetime.now(timezone.utc)
    start = int(now.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
    with closing(sqlite3.connect(path)) as db:
        if today:
            rows = db.execute("""SELECT id,rule,triggered FROM incidents WHERE triggered BETWEEN ? AND ?
                ORDER BY triggered DESC,id DESC LIMIT 51""", (start, int(now.timestamp()))).fetchall()
            items = [dict(incident_id=i, rule=r if r in (*RULES.values(), *ALERTS.values())
                          else "Other fired alert", timestamp=t) for i,r,t in rows[:50]]
            return dict(answer=f"Showing {len(items)} local incidents dated today (UTC).",
                        incidents=items, truncated=len(rows)>50, mode="deterministic")
        sql = "SELECT incident,observation FROM evidence"
        params = ()
        if iid:
            sql += " WHERE incident=?"
            params = (iid,)
        rows = db.execute(sql+" ORDER BY ts DESC LIMIT 1001", params).fetchall()
    groups = {}
    for incident, raw in rows[:1000]:
        e = json.loads(raw)
        if e["kind"] in ("failure", "web_failure") and (ip := safe_ip(e["src"])):
            groups.setdefault(ip, []).append(ref(e, incident))
    repeated = [dict(ip=ip, failures=len(refs), references=refs[:10])
                for ip, refs in sorted(groups.items(), key=lambda p: -len(p[1])) if len(refs)>1]
    return dict(answer=f"{len(repeated)} sources with repeated failures in up to 1000 recent observations.",
                sources=repeated[:50], truncated=len(rows)>1000 or len(repeated)>50, mode="deterministic")


def install(app, path, detail, demo=False):
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import JSONResponse

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        if request.url.path == "/copilot":
            return JSONResponse({"detail": "Use a 1-500 character question and optional positive incident_id."},
                                status_code=422)
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    engine = Engine(demo)
    router = APIRouter(dependencies=[Depends(engine.guard)])

    @app.get("/ai/status")
    async def status():
        return dict(provider=engine.provider.name if engine.provider else None,
                    model=engine.provider.model if isinstance(engine.provider, Ollama) else None,
                    availability=engine.availability, checked=engine.checked, busy=engine.busy,
                    configuration=engine.status, last_attempt=engine.last,
                    fallback=not engine.provider or engine.last=="provider unavailable or invalid",
                    external=bool(engine.provider and engine.provider.name=="gemini"))

    @router.post("/ai/ollama-status")
    async def probe(request: Request):
        if request.headers.get("origin") != "http://" + request.headers["host"]:
            raise HTTPException(403, "Local dashboard required")
        if not isinstance(engine.provider, Ollama):
            raise HTTPException(409, "Local provider disabled")
        if engine.busy or engine.probing:
            raise HTTPException(429, "Provider busy")
        engine.probing = True
        try:
            installed = await engine.provider.available()
            engine.availability = "Model installed" if installed else "Model missing"
        except Exception:
            engine.availability = "Check failed"
        finally:
            engine.probing = False
            engine.checked = int(time.time())
        return await status()

    async def snapshot(iid):
        return await asyncio.to_thread(detail, iid)

    @router.post("/incidents/{incident_id}/analysis")
    async def analysis(incident_id: int):
        return await engine.analyze(await snapshot(incident_id))

    @router.post("/incidents/{incident_id}/summary")
    async def summary(incident_id: int):
        result = await analysis(incident_id)
        return {k:result[k] for k in ("incident_id","timestamp","summary","mode","provider","reason",
                                     "scope","confidence","inference_ms")} | {"references": [
            f["references"][0] for f in result["findings"]]}

    @router.post("/incidents/{incident_id}/recommendations")
    async def recommendations(incident_id: int):
        result = await analysis(incident_id)
        return {k:result[k] for k in ("incident_id","timestamp","recommendations","mode","provider",
                                      "reason","findings","inference_ms")}

    @router.post("/copilot")
    async def ask(body: Question):
        q = body.question.casefold()
        iid = body.incident_id
        match = re.search(r"(?:incident\s*#?\s*|#)([0-9]+)", q)
        if match:
            target = int(match[1])
            if not 0 < target < 2**63 or (iid and iid != target):
                raise HTTPException(422, "Invalid or conflicting incident")
            iid = target
        if "today" in q:
            return await asyncio.to_thread(overview, path, True)
        if re.search(r"failure|failed|brute force", q) and re.search(r"ip|source|repeat", q):
            if iid:
                await snapshot(iid)
            return await asyncio.to_thread(overview, path, False, iid)
        if not iid:
            return dict(mode="deterministic", answer="Select an incident or ask about today or repeated failures.")
        data = await snapshot(iid)
        base = dict(mode="deterministic", incident_id=iid, timestamp=data["incident"]["triggered"])
        if re.search("risk|score|severity", q):
            risk = data["risk"]
            return dict(**base, answer=("Trigger metadata only. Unscored." if risk["score"] is None
                        else f"{risk['level']} risk ({risk['score']}/100). See the contributing factors."),
                        factors=risk["factors"], references=[ref(e,iid) for e in data["observed"][:10]])
        if re.search("related|timeline|events|correlat", q):
            return dict(**base, answer="Recent observations in time order. Links are inferred.",
                        events=[dict(**ref(e,iid), kind=e["kind"], link=e["inferred_link"])
                                for e in data["observed"][-50:]],
                        truncated=len(data["observed"])>50)
        if "powershell" in q:
            matches = [f for f in facts(data)[0]["findings"] if f["rule"] == RULES[3]]
            return dict(**base, answer=matches[0]["technical"] if matches else
                        "No observed PowerShell evidence in this snapshot.", findings=matches)
        if re.search("next|recommend|investigate|remediat|contain", q):
            result = await recommendations(iid)
            return dict(**result, answer=result["recommendations"][0])
        if re.search("summar|explain|analysis|analy[sz]e|overview|what happened", q):
            result = await summary(iid)
            return dict(**result, answer=result["summary"])
        return dict(**base, answer="Supported topics include risk, timeline, PowerShell, next steps and summary.")

    app.include_router(router)



