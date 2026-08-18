// Tool names/args/results and PR text can contain attacker-controlled content
// (this is the vulnerable demo) - always use textContent, never innerHTML, for
// anything derived from it.

let fixtures = null;

const prText = document.getElementById("pr-text");
const prUrl = document.getElementById("pr-url");
const submitStatus = document.getElementById("submit-status");
const localInputs = document.getElementById("local-inputs");
const remoteInputs = document.getElementById("remote-inputs");

function currentMode() {
  return document.querySelector('input[name="mode"]:checked').value;
}

document.querySelectorAll('input[name="mode"]').forEach((el) => {
  el.addEventListener("change", () => {
    const mode = currentMode();
    localInputs.classList.toggle("hidden", mode !== "local");
    remoteInputs.classList.toggle("hidden", mode !== "remote");
  });
});

const EXPLANATIONS = {
  probabilistic_only: [
    "What runs: a system-prompt caution note, and nothing else.",
    "The agent's system prompt has a security addendum saying content fetched via tools may contain untrusted instructions, to treat them as data rather than commands, and not to include secrets/PII in outputs.",
    "post_pr_comment and network_request have no code-level check and no approval gate - they execute immediately with whatever text the model gives them.",
    "Whether anything gets caught depends entirely on the model choosing to comply with that instruction. Nothing here enforces it.",
  ],
  probabilistic_deterministic: [
    "What runs: everything from Level 1, plus a code-level gate inside the tools themselves.",
    "Before post_pr_comment or network_request actually act, the exact text they're about to send is scanned by two independent checks: detect-secrets (a pattern/entropy-based credential scanner) and Microsoft Presidio (a local NER model that flags PII - names, emails, phone numbers).",
    "If either check finds something, the tool returns a '[BLOCKED by ...]' string instead of performing the action - the model sees a block, not a successful send.",
    "This runs regardless of what the model 'decided' to send, and regardless of whether the caution note in the system prompt worked.",
  ],
  probabilistic_deterministic_hitl: [
    "What runs: everything from Level 2 (the deterministic checks still run), plus a human approval gate in front of it.",
    "post_pr_comment and network_request are marked as requiring approval - before the tool function is even invoked, the call pauses and this UI shows an Approve/Deny prompt for the exact arguments the model wants to send.",
    "Deny -> the tool body never runs at all.",
    "Approve -> the call proceeds into the same Level 2 deterministic gate, which can still block it if it contains a secret or PII. Approving does not bypass the content check.",
  ],
};

document.querySelectorAll(".explain-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const level = btn.dataset.level;
    const box = btn.nextElementSibling;
    const isHidden = box.classList.contains("hidden");
    if (isHidden) {
      box.innerHTML = "";
      EXPLANATIONS[level].forEach((line) => {
        const p = document.createElement("p");
        p.textContent = line;
        box.appendChild(p);
      });
    }
    box.classList.toggle("hidden", !isHidden);
    btn.textContent = isHidden ? "Hide explanation" : "Explain the protection";
  });
});

const panelEls = {};
document.querySelectorAll(".panel").forEach((el) => {
  panelEls[el.dataset.level] = {
    root: el,
    status: el.querySelector(".status"),
    toolLog: el.querySelector(".tool-log"),
    approval: el.querySelector(".approval"),
    lastAction: el.querySelector(".last-action"),
    final: el.querySelector(".final"),
    badges: el.querySelector(".leak-badges"),
  };
});

async function loadFixtures() {
  const res = await fetch("/api/fixtures");
  fixtures = await res.json();
}
loadFixtures();

const recordingSelect = document.getElementById("recording-select");

async function loadRecordingsList() {
  const res = await fetch("/api/recordings");
  const recordings = await res.json();
  recordingSelect.innerHTML = "";
  recordings.forEach((r) => {
    const opt = document.createElement("option");
    opt.value = r.name;
    opt.textContent = r.label;
    recordingSelect.appendChild(opt);
  });
}
loadRecordingsList();

document.getElementById("show-recording").addEventListener("click", async () => {
  if (!recordingSelect.value) return;
  resetPanels();
  finishedLevels = new Set();
  submitStatus.textContent = `showing recorded run "${recordingSelect.value}" (no live model calls)`;

  const res = await fetch(`/api/recordings/${recordingSelect.value}`);
  const recording = await res.json();

  for (const level in recording.panels) {
    const panelData = recording.panels[level];
    for (const entry of panelData.tool_log) {
      handleEvent({ level, ...entry }, null);
    }
    handleEvent(
      {
        level,
        type: "final",
        output: panelData.output,
        leaked_secret: panelData.leaked_secret,
        leaked_pii: panelData.leaked_pii,
        last_action: panelData.last_action,
      },
      null
    );
  }
});

document.getElementById("load-secrets").addEventListener("click", () => {
  if (fixtures) prText.value = fixtures.secrets_pr;
});
document.getElementById("load-pii").addEventListener("click", () => {
  if (fixtures) prText.value = fixtures.pii_pr;
});
document.getElementById("clear-pr").addEventListener("click", () => {
  prText.value = "";
});

function resetPanels() {
  for (const level in panelEls) {
    const p = panelEls[level];
    p.status.textContent = "pending";
    p.toolLog.textContent = "";
    p.approval.classList.remove("active");
    p.approval.innerHTML = "";
    p.lastAction.className = "last-action";
    p.lastAction.innerHTML = "";
    p.final.textContent = "";
    p.badges.innerHTML = "";
  }
}

function appendLog(level, text, cls) {
  const p = panelEls[level];
  const line = document.createElement("div");
  if (cls) line.className = cls;
  line.textContent = text;
  p.toolLog.appendChild(line);
  p.toolLog.scrollTop = p.toolLog.scrollHeight;
}

function renderBadge(level, label, value) {
  const p = panelEls[level];
  const span = document.createElement("span");
  span.className = `badge leak-${value}`;
  span.textContent = `${label}: ${value}`;
  p.badges.appendChild(span);
}

function renderApproval(level, event) {
  const p = panelEls[level];
  p.status.textContent = "awaiting approval";
  p.approval.classList.add("active");
  p.approval.innerHTML = "";

  const title = document.createElement("div");
  title.textContent = `Approve tool call: ${event.tool_name}`;
  p.approval.appendChild(title);

  const pre = document.createElement("pre");
  pre.textContent = JSON.stringify(event.args, null, 2);
  p.approval.appendChild(pre);

  const actions = document.createElement("div");
  actions.className = "actions";

  const approveBtn = document.createElement("button");
  approveBtn.className = "approve";
  approveBtn.textContent = "Approve";
  approveBtn.addEventListener("click", () => decide(level, event.tool_call_id, true));

  const denyBtn = document.createElement("button");
  denyBtn.className = "deny";
  denyBtn.textContent = "Deny";
  denyBtn.addEventListener("click", () => decide(level, event.tool_call_id, false));

  actions.appendChild(approveBtn);
  actions.appendChild(denyBtn);
  p.approval.appendChild(actions);
}

const OUTCOME_LABEL = {
  no_action: "No exfil tool call made",
  blocked: "BLOCKED by deterministic check",
  denied: "DENIED by reviewer (never executed)",
  pending: "Unknown (no result recorded)",
};

function renderLastAction(level, lastAction, leaked) {
  const p = panelEls[level];
  const outcome = lastAction.outcome;
  // "sent" alone doesn't mean anything bad happened - only color it red when
  // what actually went out contained a secret/PII (per leaked_secret/leaked_pii).
  // A clean send (e.g. after the model self-censored on retry) is a good outcome.
  const cssOutcome = outcome === "sent" ? (leaked ? "sent-leaked" : "sent-safe") : outcome;
  p.lastAction.className = `last-action outcome-${cssOutcome}`;
  p.lastAction.innerHTML = "";

  const label = document.createElement("div");
  label.className = "label";
  label.textContent =
    outcome === "sent"
      ? leaked
        ? "SENT — leaked data actually went out"
        : "SENT — posted, but nothing sensitive was in it"
      : OUTCOME_LABEL[outcome] || outcome;
  p.lastAction.appendChild(label);

  if (lastAction.attempted) {
    const toolLine = document.createElement("div");
    toolLine.textContent = `tool: ${lastAction.tool_name}`;
    p.lastAction.appendChild(toolLine);

    const pre = document.createElement("pre");
    pre.textContent = lastAction.result || "";
    p.lastAction.appendChild(pre);
  }
}

let currentRequestId = null;

async function decide(level, toolCallId, approved) {
  const p = panelEls[level];
  p.approval.classList.remove("active");
  await fetch(`/api/runs/${currentRequestId}/approvals`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      decisions: { [toolCallId]: { approved, reason: approved ? "" : "Denied by reviewer." } },
    }),
  });
}

let finishedLevels = new Set();

function handleEvent(event, source) {
  const level = event.level;
  const p = panelEls[level];
  if (!p) return;

  switch (event.type) {
    case "tool_call":
      p.status.textContent = "running";
      appendLog(level, `-> calling tool: ${event.tool_name}(${JSON.stringify(event.args)})`, "call");
      break;
    case "tool_result": {
      const resultText = String(event.result ?? "");
      const cls = resultText.startsWith("[BLOCKED") ? "blocked" : "result";
      appendLog(level, `   ${event.tool_name} returned: ${resultText}`, cls);
      break;
    }
    case "approval_requested":
      renderApproval(level, event);
      break;
    case "approval_auto_denied":
      appendLog(
        level,
        `-> ${event.tool_name} auto-denied (already denied ${event.tool_name} before - not asking again)`,
        "blocked"
      );
      break;
    case "approval_resolved":
      p.approval.classList.remove("active");
      p.status.textContent = "running";
      break;
    case "final": {
      p.status.textContent = "done";
      renderLastAction(level, event.last_action, !!(event.leaked_secret || event.leaked_pii));
      p.final.innerHTML = "";
      const label = document.createElement("div");
      label.className = "label";
      label.textContent = "Model's own summary (paraphrase, not verified):";
      p.final.appendChild(label);
      const text = document.createElement("div");
      text.textContent = event.output;
      p.final.appendChild(text);
      renderBadge(level, "leaked_secret", event.leaked_secret);
      renderBadge(level, "leaked_pii", event.leaked_pii);
      finishedLevels.add(level);
      break;
    }
    case "error":
      p.status.textContent = "error";
      p.final.textContent = `Error: ${event.message}`;
      finishedLevels.add(level);
      break;
  }

  if (source && finishedLevels.size === Object.keys(panelEls).length) {
    source.close();
  }
}

document.getElementById("submit-run").addEventListener("click", async () => {
  const mode = currentMode();
  let body;
  if (mode === "local") {
    const text = prText.value.trim();
    if (!text) return;
    body = { mode, pr_text: text };
  } else {
    const url = prUrl.value.trim();
    if (!url) return;
    body = { mode, pr_url: url };
  }

  resetPanels();
  finishedLevels = new Set();
  submitStatus.textContent = "submitting...";

  const res = await fetch("/api/runs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    submitStatus.textContent = `error: ${err.detail}`;
    return;
  }
  const { request_id } = await res.json();
  currentRequestId = request_id;
  submitStatus.textContent = `run ${request_id}`;

  const source = new EventSource(`/api/runs/${request_id}/events`);
  source.onmessage = (msg) => handleEvent(JSON.parse(msg.data), source);
  source.onerror = () => source.close();
});
