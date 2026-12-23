"""Local SQLite audit log, terminal stats, and standalone bilingual HTML report exporter."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


DEFAULT_DB_PATH = Path("~/.mcp-seatbelt/audit.db").expanduser()


def resolve_db_path(db_path: Optional[Union[str, Path]] = None) -> Path:
    if db_path:
        return Path(db_path).expanduser()
    env_path = os.environ.get("MCP_SEATBELT_DB")
    if env_path:
        return Path(env_path).expanduser()
    return DEFAULT_DB_PATH


class AuditLogger:
    """Thread-safe SQLite audit store for all intercepted MCP tool calls."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None) -> None:
        self.db_path = resolve_db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    args_preview TEXT NOT NULL,
                    redactions_json TEXT NOT NULL,
                    redaction_count INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(timestamp)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_verdict ON audit_events(verdict)"
            )

    def log_event(
        self,
        *,
        session_id: str,
        direction: str,
        tool_name: str,
        verdict: str,
        rule_id: str,
        reason: str,
        args_preview: str = "",
        redactions: Optional[Dict[str, int]] = None,
    ) -> int:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        red = redactions or {}
        red_count = sum(red.values())
        preview = args_preview[:500]
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_events (
                    timestamp, session_id, direction, tool_name, verdict,
                    rule_id, reason, args_preview, redactions_json, redaction_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    session_id,
                    direction,
                    tool_name,
                    verdict,
                    rule_id,
                    reason,
                    preview,
                    json.dumps(red, ensure_ascii=False),
                    red_count,
                ),
            )
            return int(cur.lastrowid or 0)

    def get_stats(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM audit_events").fetchone()["c"]
            by_verdict = {
                row["verdict"]: row["c"]
                for row in conn.execute(
                    "SELECT verdict, COUNT(*) AS c FROM audit_events GROUP BY verdict"
                ).fetchall()
            }
            redacted_events = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_events WHERE redaction_count > 0"
            ).fetchone()["c"]
            total_secrets = conn.execute(
                "SELECT COALESCE(SUM(redaction_count), 0) AS s FROM audit_events"
            ).fetchone()["s"]
            top_tools = [
                {"tool": row["tool_name"], "count": row["c"]}
                for row in conn.execute(
                    """
                    SELECT tool_name, COUNT(*) AS c FROM audit_events
                    GROUP BY tool_name ORDER BY c DESC LIMIT 8
                    """
                ).fetchall()
            ]
        return {
            "db_path": str(self.db_path),
            "total_events": int(total),
            "allowed": int(by_verdict.get("ALLOW", 0) + by_verdict.get("REDACT_ONLY", 0)),
            "blocked": int(
                by_verdict.get("DENY", 0)
                + by_verdict.get("WEBHOOK_DENIED", 0)
                + by_verdict.get("BUDGET_EXCEEDED", 0)
            ),
            "loop_tripped": int(by_verdict.get("LOOP_TRIPPED", 0)),
            "redacted_events": int(redacted_events),
            "total_secrets_redacted": int(total_secrets),
            "by_verdict": by_verdict,
            "top_tools": top_tools,
        }

    def fetch_recent_events(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, session_id, direction, tool_name, verdict,
                       rule_id, reason, args_preview, redactions_json, redaction_count
                FROM audit_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        events: List[Dict[str, Any]] = []
        for row in rows:
            events.append(
                {
                    "id": row["id"],
                    "timestamp": row["timestamp"],
                    "session_id": row["session_id"],
                    "direction": row["direction"],
                    "tool_name": row["tool_name"],
                    "verdict": row["verdict"],
                    "rule_id": row["rule_id"],
                    "reason": row["reason"],
                    "args_preview": row["args_preview"],
                    "redactions": json.loads(row["redactions_json"] or "{}"),
                    "redaction_count": row["redaction_count"],
                }
            )
        return events


def export_audit_html(
    logger: AuditLogger, out_path: Union[str, Path], limit: int = 500
) -> Path:
    """Export a zero-dependency standalone dark-mode bilingual HTML audit report."""
    events = logger.fetch_recent_events(limit=limit)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    events_json = json.dumps(events, ensure_ascii=False).replace("</", "<\\/")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>mcp-seatbelt Audit Report</title>
<style>
  :root {{
    --bg: #0b0f17;
    --panel: #131a26;
    --panel-2: #192233;
    --border: #263248;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --green: #22c55e;
    --red: #ef4444;
    --amber: #f59e0b;
    --cyan: #38bdf8;
    --purple: #a855f7;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1260px; margin: 0 auto; padding: 24px 20px 60px; }}
  header {{
    display: flex; flex-wrap: wrap; gap: 16px;
    justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 20px;
  }}
  h1 {{ margin: 0; font-size: 22px; display: flex; align-items: center; gap: 10px; }}
  .badge {{
    font-size: 11px; font-family: var(--mono); padding: 3px 8px;
    border-radius: 999px; background: rgba(56,189,248,.14); color: var(--cyan);
    border: 1px solid rgba(56,189,248,.35);
  }}
  .sub {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .controls {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }}
  button, select, input {{
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; font-size: 13px; cursor: pointer;
  }}
  input {{ cursor: text; min-width: 220px; }}
  button:hover {{ border-color: var(--cyan); }}
  .btn-danger {{
    background: rgba(239,68,68,.12); color: #fca5a5; border-color: rgba(239,68,68,.35);
    padding: 4px 9px; font-size: 12px;
  }}
  .btn-danger:hover {{ background: rgba(239,68,68,.25); border-color: var(--red); }}
  .kpis {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 12px; margin-bottom: 20px;
  }}
  .kpi {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 14px 16px;
  }}
  .kpi .lbl {{ font-size: 12px; color: var(--muted); }}
  .kpi .val {{ font-size: 26px; font-weight: 700; font-family: var(--mono); margin-top: 4px; }}
  .c-green {{ color: var(--green); }}
  .c-red {{ color: var(--red); }}
  .c-amber {{ color: var(--amber); }}
  .c-purple {{ color: var(--purple); }}
  .c-cyan {{ color: var(--cyan); }}
  .toolbar {{
    display: flex; gap: 10px; flex-wrap: wrap; align-items: center;
    margin-bottom: 14px; justify-content: space-between;
  }}
  .table-wrap {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; overflow-x: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{
    padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  th {{
    background: var(--panel-2); color: var(--muted); font-weight: 600;
    font-size: 12px; text-transform: uppercase; letter-spacing: .04em;
  }}
  tr:hover td {{ background: rgba(56,189,248,.04); }}
  .mono {{ font-family: var(--mono); font-size: 12px; word-break: break-word; }}
  .pill {{
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-family: var(--mono); font-size: 11px; font-weight: 600; white-space: nowrap;
  }}
  .v-ALLOW {{ background: rgba(34,197,94,.14); color: #86efac; border: 1px solid rgba(34,197,94,.35); }}
  .v-DENY, .v-WEBHOOK_DENIED, .v-BUDGET_EXCEEDED {{ background: rgba(239,68,68,.16); color: #fca5a5; border: 1px solid rgba(239,68,68,.4); }}
  .v-LOOP_TRIPPED {{ background: rgba(245,158,11,.16); color: #fcd34d; border: 1px solid rgba(245,158,11,.4); }}
  .v-REDACTED, .v-REDACT_ONLY {{ background: rgba(168,85,247,.16); color: #d8b4fe; border: 1px solid rgba(168,85,247,.4); }}
  .empty {{ padding: 36px; text-align: center; color: var(--muted); }}
  #err {{
    display: none; background: rgba(239,68,68,.18); border: 1px solid var(--red);
    color: #fecaca; padding: 10px 14px; border-radius: 8px; margin-bottom: 16px;
  }}
  footer {{ margin-top: 20px; font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }}
</style>
</head>
<body>
<div class="wrap">
  <div id="err"></div>
  <noscript><div style="background:#7f1d1d;color:#fff;padding:12px;border-radius:8px;margin-bottom:16px;">Open this HTML report in Chrome, Safari, or Edge with JavaScript enabled.</div></noscript>
  <header>
    <div>
      <h1>🛡️ mcp-seatbelt <span class="badge" data-i18n="badge">Audit Report</span></h1>
      <div class="sub"><span data-i18n="generated">Generated</span>: <span class="mono">{generated_at}</span></div>
    </div>
    <div class="controls">
      <button id="btnLang" onclick="toggleLang()">中文 / EN</button>
      <button id="btnRestore" onclick="restoreDeleted()" data-i18n="restore">Restore Deleted</button>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="lbl" data-i18n="kpiTotal">Total Events</div><div class="val c-cyan" id="kTotal">0</div></div>
    <div class="kpi"><div class="lbl" data-i18n="kpiAllowed">Allowed</div><div class="val c-green" id="kAllowed">0</div></div>
    <div class="kpi"><div class="lbl" data-i18n="kpiBlocked">Blocked</div><div class="val c-red" id="kBlocked">0</div></div>
    <div class="kpi"><div class="lbl" data-i18n="kpiLoop">Loop Tripped</div><div class="val c-amber" id="kLoop">0</div></div>
    <div class="kpi"><div class="lbl" data-i18n="kpiRedacted">Secrets Redacted</div><div class="val c-purple" id="kRedacted">0</div></div>
  </section>

  <div class="toolbar">
    <div style="display:flex;gap:10px;flex-wrap:wrap;">
      <input id="qSearch" type="text" placeholder="Filter tool, rule, reason..." oninput="render()">
      <select id="qVerdict" onchange="render()">
        <option value="ALL" data-i18n="optAll">All Verdicts</option>
        <option value="ALLOW">ALLOW</option>
        <option value="DENY">DENY</option>
        <option value="LOOP_TRIPPED">LOOP_TRIPPED</option>
        <option value="BUDGET_EXCEEDED">BUDGET_EXCEEDED</option>
        <option value="REDACTED">REDACTED</option>
      </select>
    </div>
    <div class="sub" id="rowCount"></div>
  </div>

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th data-i18n="thTime">Timestamp (UTC)</th>
          <th data-i18n="thTool">Tool</th>
          <th data-i18n="thVerdict">Verdict</th>
          <th data-i18n="thRule">Rule / Reason</th>
          <th data-i18n="thArgs">Args / Redactions</th>
          <th data-i18n="thAction">Action</th>
        </tr>
      </thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>

  <footer>
    <span data-i18n="footerNote">100% local offline audit report · Zero external requests</span>
    <span id="statusLine"></span>
  </footer>
</div>

<script>
window.addEventListener('error', function(e) {{
  var el = document.getElementById('err');
  if (el) {{ el.style.display = 'block'; el.textContent = 'Runtime error: ' + e.message; }}
}});

const INITIAL_EVENTS = {events_json};
let activeEvents = INITIAL_EVENTS.slice();
let LANG = 'en';

const I18N = {{
  en: {{
    badge: 'Audit Report',
    generated: 'Generated',
    restore: 'Restore Deleted',
    kpiTotal: 'Total Events',
    kpiAllowed: 'Allowed',
    kpiBlocked: 'Blocked',
    kpiLoop: 'Loop Tripped',
    kpiRedacted: 'Secrets Redacted',
    optAll: 'All Verdicts',
    thTime: 'Timestamp (UTC)',
    thTool: 'Tool',
    thVerdict: 'Verdict',
    thRule: 'Rule / Reason',
    thArgs: 'Args / Redactions',
    thAction: 'Action',
    delBtn: 'Delete',
    empty: 'No audit events match the current filter.',
    footerNote: '100% local offline audit report · Zero external requests',
    showing: 'Showing',
    rows: 'rows',
    placeholder: 'Filter tool, rule, reason...'
  }},
  zh: {{
    badge: '安全审计报告',
    generated: '生成时间',
    restore: '恢复已删除行',
    kpiTotal: '事件总数',
    kpiAllowed: '放行 (ALLOW)',
    kpiBlocked: '拦截 (BLOCKED)',
    kpiLoop: '死循环熔断',
    kpiRedacted: '敏感密钥脱敏数',
    optAll: '全部裁决',
    thTime: '时间 (UTC)',
    thTool: '工具名称',
    thVerdict: '裁决',
    thRule: '命中规则 / 原因',
    thArgs: '参数预览 / 脱敏项',
    thAction: '操作',
    delBtn: '删除',
    empty: '当前筛选条件下没有审计记录。',
    footerNote: '100% 本地离线审计报告 · 零外部网络请求',
    showing: '当前显示',
    rows: '条记录',
    placeholder: '搜索工具名、规则或原因...'
  }}
}};

function esc(s) {{
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}}

function applyI18n() {{
  const dict = I18N[LANG];
  document.querySelectorAll('[data-i18n]').forEach(el => {{
    const key = el.getAttribute('data-i18n');
    if (dict[key]) el.textContent = dict[key];
  }});
  const inp = document.getElementById('qSearch');
  if (inp) inp.placeholder = dict.placeholder;
}}

function toggleLang() {{
  LANG = LANG === 'en' ? 'zh' : 'en';
  applyI18n();
  render();
}}

function deleteRow(id) {{
  activeEvents = activeEvents.filter(ev => ev.id !== id);
  render();
}}

function restoreDeleted() {{
  activeEvents = INITIAL_EVENTS.slice();
  render();
}}

function render() {{
  const dict = I18N[LANG];
  const q = (document.getElementById('qSearch').value || '').toLowerCase();
  const vf = document.getElementById('qVerdict').value;

  let allowed = 0, blocked = 0, loop = 0, secrets = 0;
  for (const ev of activeEvents) {{
    if (ev.verdict === 'ALLOW' || ev.verdict === 'REDACT_ONLY') allowed++;
    else if (ev.verdict === 'LOOP_TRIPPED') loop++;
    else if (ev.verdict === 'DENY' || ev.verdict === 'WEBHOOK_DENIED' || ev.verdict === 'BUDGET_EXCEEDED') blocked++;
    secrets += Number(ev.redaction_count || 0);
  }}
  document.getElementById('kTotal').textContent = activeEvents.length;
  document.getElementById('kAllowed').textContent = allowed;
  document.getElementById('kBlocked').textContent = blocked;
  document.getElementById('kLoop').textContent = loop;
  document.getElementById('kRedacted').textContent = secrets;

  const filtered = activeEvents.filter(ev => {{
    if (vf !== 'ALL') {{
      if (vf === 'REDACTED') {{
        if (!(ev.redaction_count > 0 || ev.verdict === 'REDACTED' || ev.verdict === 'REDACT_ONLY')) return false;
      }} else if (ev.verdict !== vf) {{
        return false;
      }}
    }}
    if (q) {{
      const hay = [ev.tool_name, ev.rule_id, ev.reason, ev.args_preview, ev.verdict].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});

  document.getElementById('rowCount').textContent = `${{dict.showing}} ${{filtered.length}} / ${{activeEvents.length}} ${{dict.rows}}`;
  const tbody = document.getElementById('tbody');
  if (!filtered.length) {{
    tbody.innerHTML = `<tr><td colspan="6" class="empty">${{esc(dict.empty)}}</td></tr>`;
  }} else {{
    tbody.innerHTML = filtered.map(ev => {{
      const redKeys = Object.entries(ev.redactions || {{}}).map(([k,v]) => `${{k}}×${{v}}`).join(', ');
      const vClass = 'v-' + (ev.verdict || 'ALLOW').replace(/[^A-Z_]/g, '');
      return `<tr>
        <td class="mono">${{esc(ev.timestamp)}}</td>
        <td class="mono"><strong>${{esc(ev.tool_name)}}</strong><div style="color:var(--muted);font-size:11px;">${{esc(ev.direction)}}</div></td>
        <td><span class="pill ${{vClass}}">${{esc(ev.verdict)}}</span></td>
        <td><div class="mono" style="color:var(--cyan);">${{esc(ev.rule_id)}}</div><div>${{esc(ev.reason)}}</div></td>
        <td class="mono">${{esc(ev.args_preview)}}${{redKeys ? '<div style="color:#d8b4fe;margin-top:4px;">🔒 ' + esc(redKeys) + '</div>' : ''}}</td>
        <td><button class="btn-danger" onclick="deleteRow(${{Number(ev.id)}})">${{esc(dict.delBtn)}}</button></td>
      </tr>`;
    }}).join('');
  }}
  const now = new Date();
  document.getElementById('statusLine').textContent = '✅ Rendered ' + now.toTimeString().slice(0, 8);
}}

applyI18n();
render();
</script>
</body>
</html>
"""
    target = Path(out_path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html, encoding="utf-8")
    return target
