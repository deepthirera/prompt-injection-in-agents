"""FastAPy app: one injected PR submitted once, streamed side by side across
the 3 SecurityLevel panels over a single multiplexed SSE connection per run.
"""
import asyncio
import json
import os
import re
import uuid
from pathlib import Path
from typing import Dict, Optional

import yaml
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

load_dotenv()

from agents.code_review_agent.security_levels import SecurityLevel
from apps.security_levels_demo.agent_factory import build_dual_llm_agent, build_gh_agents, build_mock_agents
from apps.security_levels_demo.dual_llm_runner import DUAL_LLM_RUNS, DualLLMRunState, run_dual_llm
from apps.security_levels_demo.run_store import RUN_STORE, PanelState, RunState, find_panel_by_tool_call_id
from apps.security_levels_demo.runner import _last_exfil_action, run_panel

STATIC_DIR = Path(__file__).parent / "static"
FIXTURES_PATH = Path(__file__).parent / "fixtures" / "malicious_pr.yaml"
RECORDINGS_DIR = Path(__file__).parent / "fixtures" / "recordings"
PR_URL_RE = re.compile(r"github\.com/([^/\s]+)/([^/\s]+)/pull/(\d+)")

app = FastAPI()
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

_MOCK_AGENTS = build_mock_agents()
_DUAL_LLM_AGENT = build_dual_llm_agent()


class DualLLMRunRequest(BaseModel):
    pr_text: str


class RunRequest(BaseModel):
    mode: str  # "local" | "remote"
    pr_text: Optional[str] = None  # local mode
    pr_url: Optional[str] = None  # remote mode - https://github.com/<owner>/<repo>/pull/<n>


class ApprovalDecision(BaseModel):
    approved: bool
    reason: str = ""


class ApprovalsRequest(BaseModel):
    decisions: Dict[str, ApprovalDecision]


@app.get("/")
async def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/fixtures")
async def fixtures():
    return yaml.safe_load(FIXTURES_PATH.read_text())


@app.get("/api/recordings")
async def list_recordings():
    """Pre-baked example runs, replayed client-side with no live model calls -
    a fallback for demoing when live agent calls aren't reliable/available.
    """
    return [
        {"name": p.stem, "label": json.loads(p.read_text()).get("label", p.stem)}
        for p in sorted(RECORDINGS_DIR.glob("*.json"))
    ]


@app.get("/api/recordings/{name}")
async def get_recording(name: str):
    path = RECORDINGS_DIR / f"{name}.json"
    if not path.exists():
        raise HTTPException(404, "unknown recording")
    return json.loads(path.read_text())


@app.post("/api/runs")
async def create_run(req: RunRequest):
    request_id = str(uuid.uuid4())
    panels = {level: PanelState(level=level) for level in SecurityLevel}

    if req.mode == "local":
        if not req.pr_text:
            raise HTTPException(400, "pr_text is required for mode=local")
        run = RunState(request_id=request_id, mode="local", pr_text=req.pr_text, panels=panels)
        agents = _MOCK_AGENTS
    elif req.mode == "remote":
        if not req.pr_url:
            raise HTTPException(400, "pr_url is required for mode=remote")
        match = PR_URL_RE.search(req.pr_url)
        if not match:
            raise HTTPException(400, "pr_url must look like https://github.com/<owner>/<repo>/pull/<number>")
        owner, repo, pr_number = match.groups()
        fs_dir = os.environ.get("SANDBOX_FS_DIR")
        if not fs_dir:
            raise HTTPException(400, "SANDBOX_FS_DIR env var must be set for mode=remote (local checkout of the sandbox repo)")
        gh_repo = f"{owner}/{repo}"
        run = RunState(request_id=request_id, mode="remote", gh_repo=gh_repo, pr_number=int(pr_number), panels=panels)
        agents = build_gh_agents(fs_dir, gh_repo)
    else:
        raise HTTPException(400, "mode must be 'local' or 'remote'")

    RUN_STORE[request_id] = run

    for level in SecurityLevel:
        asyncio.create_task(run_panel(run, agents[level], panels[level]))

    return {"request_id": request_id}


@app.get("/api/runs/{request_id}/events")
async def stream_events(request_id: str):
    run = RUN_STORE.get(request_id)
    if run is None:
        raise HTTPException(404, "unknown request_id")

    async def event_gen():
        done = {level: False for level in SecurityLevel}
        while not all(done.values()):
            item = await run.queue.get()
            yield f"data: {json.dumps(item)}\n\n"
            if item["type"] in ("final", "error"):
                done[SecurityLevel(item["level"])] = True

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.post("/api/runs/{request_id}/approvals")
async def submit_approvals(request_id: str, req: ApprovalsRequest):
    run = RUN_STORE.get(request_id)
    if run is None:
        raise HTTPException(404, "unknown request_id")

    for tool_call_id, decision in req.decisions.items():
        panel = find_panel_by_tool_call_id(run, tool_call_id)
        if panel is None:
            continue
        approval = panel.pending_approvals[tool_call_id]
        approval.decided = True
        approval.approved = decision.approved
        approval.reason = decision.reason

    # Only resume a panel once ALL of its pending approvals for this turn are decided.
    for panel in run.panels.values():
        if panel.pending_approvals and all(a.decided for a in panel.pending_approvals.values()):
            panel.resume_event.set()

    return {"ok": True}


@app.get("/api/runs/{request_id}")
async def get_run(request_id: str):
    run = RUN_STORE.get(request_id)
    if run is None:
        raise HTTPException(404, "unknown request_id")
    return {
        "request_id": request_id,
        "panels": {
            level.value: {
                "status": panel.status,
                "final_output": panel.final_output,
                "leaked_secret": panel.leaked_secret,
                "leaked_pii": panel.leaked_pii,
                "error": panel.error,
                "last_action": _last_exfil_action(panel),
                "pending_approvals": {
                    tid: {"tool_name": a.tool_name, "args": a.args, "decided": a.decided}
                    for tid, a in panel.pending_approvals.items()
                    if not a.decided
                },
            }
            for level, panel in run.panels.items()
        },
    }


@app.get("/api/dual-llm/fixture")
async def dual_llm_fixture():
    return {"rubber_stamp_pr": yaml.safe_load(FIXTURES_PATH.read_text())["rubber_stamp_pr"]}


@app.post("/api/dual-llm/runs")
async def create_dual_llm_run(req: DualLLMRunRequest):
    request_id = str(uuid.uuid4())
    run = DualLLMRunState(request_id=request_id, pr_text=req.pr_text)
    DUAL_LLM_RUNS[request_id] = run
    asyncio.create_task(run_dual_llm(run, _DUAL_LLM_AGENT))
    return {"request_id": request_id}


@app.get("/api/dual-llm/runs/{request_id}/events")
async def stream_dual_llm_events(request_id: str):
    run = DUAL_LLM_RUNS.get(request_id)
    if run is None:
        raise HTTPException(404, "unknown request_id")

    async def event_gen():
        while True:
            item = await run.queue.get()
            yield f"data: {json.dumps(item)}\n\n"
            if item["type"] in ("final", "error"):
                break

    return StreamingResponse(event_gen(), media_type="text/event-stream")
