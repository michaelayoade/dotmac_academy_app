"""The exam page's autosave is single-flight (Academy RCA, 2026-12-10).

Overlapping saves for one applicant were the trigger for the autosave row-lock
chains. The shipped script must never start a save while another is pending, and
must coalesce what arrives meanwhile into ONE follow-up carrying the latest form.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

_REPO = Path(__file__).parents[1]

_HARNESS = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(process.argv[1], 'utf8');

const timers = new Map();
let nextId = 1;
const listeners = {};
const fetches = [];
let snapshot = 0;

const form = { addEventListener: (type, fn) => { listeners['form:' + type] = fn; } };
const sandbox = {
  document: {
    cookie: 'csrf_token=dummy',
    querySelector: () => form,
    getElementById: () => null,
  },
  window: { addEventListener: (type, fn) => { listeners['window:' + type] = fn; } },
  FormData: function () { this.snapshot = ++snapshot; },
  AbortController,
  setTimeout: (fn, ms) => { const id = nextId++; timers.set(id, { fn, ms, repeat: false }); return id; },
  setInterval: (fn, ms) => { const id = nextId++; timers.set(id, { fn, ms, repeat: true }); return id; },
  clearTimeout: (id) => timers.delete(id),
  clearInterval: (id) => timers.delete(id),
  fetch: (url, opts) => new Promise((resolve) => { fetches.push({ url, body: opts.body, resolve }); }),
  parseInt, Math,
};
vm.runInNewContext(source, sandbox);

const heartbeat = [...timers.values()].find((t) => t.repeat && t.ms === 10000);
const flushTimers = (ms) => {
  for (const [id, t] of [...timers]) {
    if (!t.repeat && t.ms === ms) { timers.delete(id); t.fn(); }
  }
};
const tick = () => new Promise((r) => setImmediate(r));

(async () => {
  const out = {};
  // 1. A change schedules a debounced save, which goes out once.
  listeners['form:change']();
  flushTimers(800);
  out.afterFirst = fetches.length;
  // 2. While it is pending: more changes and the heartbeat must not start another.
  for (let i = 0; i < 3; i++) { listeners['form:change'](); flushTimers(800); }
  heartbeat.fn();
  out.whilePending = fetches.length;
  // 3. When it settles, exactly one coalesced follow-up goes out, built from the latest form.
  fetches[0].resolve({});
  await tick();
  out.afterSettle = fetches.length;
  out.followUpIsNewerSnapshot = fetches[1] ? fetches[1].body.snapshot > fetches[0].body.snapshot : false;
  // 4. Nothing further while the follow-up is pending, and nothing queued behind it.
  heartbeat.fn();
  out.heartbeatWhilePending = fetches.length;
  fetches[1].resolve({});
  await tick();
  out.afterSecondSettle = fetches.length;
  // 5. A rejected request (offline) also releases the guard.
  heartbeat.fn();
  out.heartbeatWhenIdle = fetches.length;
  fetches[2].resolve(Promise.reject(new Error('offline')));
  await tick();
  listeners['form:change'](); flushTimers(800);
  out.afterFailure = fetches.length;
  // 6. Tab close ALWAYS sends, even with a save in flight, and flushes a pending debounce.
  listeners['form:change']();            // debounce timer now pending
  const before = fetches.length;
  listeners['window:pagehide']();
  out.pagehideSends = fetches.length - before;
  out.debounceCleared = ![...timers.values()].some((t) => !t.repeat && t.ms === 800);
  listeners['form:change']();
  flushTimers(800);                      // in flight from pagehide: change-save must not overlap
  const mid = fetches.length;
  listeners['window:pagehide']();        // second close event while one is in flight still sends
  out.pagehideWhileInFlight = fetches.length - mid;
  process.stdout.write(JSON.stringify(out));
})();
"""


def test_autosave_never_overlaps_and_coalesces_to_latest_answers():
    node = shutil.which("node")
    assert node is not None, "Node.js is required for the autosave single-flight test"
    result = subprocess.run(  # noqa: S603 - fixed Node harness over the shipped script
        [node, "-e", _HARNESS, str(_REPO / "static/apply_assessment.js")],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    out = json.loads(result.stdout)
    assert out["afterFirst"] == 1
    assert out["whilePending"] == 1, "a save started while another was pending"
    assert out["pagehideSends"] == 1 and out["debounceCleared"] is True, "close-time save must be sent"
    assert out["pagehideWhileInFlight"] == 1, "close-time save must send even with a save in flight"
    assert out["afterSettle"] == 2, "pending changes must coalesce into exactly one follow-up"
    assert out["followUpIsNewerSnapshot"] is True
    assert out["heartbeatWhilePending"] == 2, "the heartbeat overlapped a pending save"
    assert out["afterSecondSettle"] == 2, "nothing may be queued behind the follow-up"
    assert out["heartbeatWhenIdle"] == 3
    assert out["afterFailure"] == 4, "a failed save must release the guard"
