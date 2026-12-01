"""Minimal dashboard: the 'hero screen' (allowed scope vs actual access), alerts, approvals, chain status.

Plain HTML + fetch(), no build step, so the self-hosted image stays one Python
process. Every value from the API goes through esc() before reaching the DOM:
resource URIs are chosen by agents, and an agent steered by prompt injection
could otherwise plant <script> in a compliance officer's browser.
"""
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ScopeGuard</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0f1115;--card:#171a21;--fg:#e6e8ee;--mut:#8b93a7;--ok:#2fb67c;--warn:#e0a526;--bad:#e5484d;--line:#262a35}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
header{display:flex;gap:12px;align-items:center;padding:14px 20px;border-bottom:1px solid var(--line)}
header h1{font-size:16px;margin:0}header input{flex:1;max-width:420px;background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 8px}
button{background:#2b3140;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 10px;cursor:pointer}
main{display:grid;grid-template-columns:320px 1fr;gap:16px;padding:16px 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin-bottom:16px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);margin:0 0 8px}
.task{padding:8px;border-radius:6px;cursor:pointer;border:1px solid transparent}.task:hover,.task.sel{border-color:var(--line);background:#1d212b}
.mut{color:var(--mut)}.pill{display:inline-block;padding:1px 7px;border-radius:99px;font-size:12px;font-weight:600}
.allow{background:#163828;color:var(--ok)}.flag,.approve_required,.observed{background:#3a2e12;color:var(--warn)}.deny{background:#3d1718;color:var(--bad)}.recorded{background:#222838;color:var(--mut)}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px 6px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mut);font-weight:500;font-size:12px}
code{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}.row{display:flex;gap:24px;flex-wrap:wrap}
.chain-ok{color:var(--ok)}.chain-bad{color:var(--bad)}
</style></head><body>
<header><h1>ScopeGuard</h1><input id="key" type="password" placeholder="Admin key (sg_admin_...)"><button onclick="save()">Load</button><span id="chain" class="mut"></span></header>
<main>
<section><div class="card"><h2>Task Contracts</h2><div id="tasks" class="mut">Enter your admin key.</div></div>
<div class="card"><h2>Pending wall-crossing approvals</h2><div id="approvals" class="mut">-</div></div></section>
<section><div class="card"><h2>Timeline: allowed scope vs actual access</h2><div id="timeline" class="mut">Pick a task.</div></div>
<div class="card"><h2>Alerts</h2><div id="alerts" class="mut">-</div></div></section>
</main>
<script>
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let KEY=localStorage.getItem('sg_key')||'';document.getElementById('key').value=KEY;
function save(){KEY=document.getElementById('key').value.trim();localStorage.setItem('sg_key',KEY);load()}
async function api(p,opt={}){const r=await fetch(p,{...opt,headers:{'Authorization':'Bearer '+KEY,'Content-Type':'application/json'}});if(!r.ok)throw new Error(r.status);return r.json()}
const pill=d=>`<span class="pill ${esc(d)}">${esc(d)}</span>`;
async function load(){
 try{const c=await api('/v1/audit/verify');document.getElementById('chain').innerHTML=c.ok?`<span class="chain-ok">Audit chain verified · ${c.entries} entries</span>`:`<span class="chain-bad">Audit chain BROKEN at #${esc(c.broken_at_seq)}: ${esc(c.problem)}</span>`}catch(e){document.getElementById('chain').textContent='Bad key?';return}
 const tasks=await api('/v1/tasks');document.getElementById('tasks').innerHTML=tasks.map(t=>`<div class="task" onclick="show('${esc(t.id)}',this)"><div>${esc(t.purpose)}</div><div class="mut"><code>${esc(t.id)}</code> · ${esc(t.status)} · reads ${t.reads_so_far}/${t.max_reads}</div></div>`).join('')||'No tasks yet.';
 const ap=await api('/v1/approvals?status=pending');document.getElementById('approvals').innerHTML=ap.map(a=>`<div style="margin-bottom:8px"><b>${esc(a.groups[0])} ⟷ ${esc(a.groups[1])}</b><div class="mut"><code>${esc(a.resource_uri)}</code></div><button onclick="decide('${esc(a.id)}','approve')">Approve 1h</button> <button onclick="decide('${esc(a.id)}','deny')">Deny</button></div>`).join('')||'None.';
 const al=await api('/v1/alerts');document.getElementById('alerts').innerHTML=al.length?`<table><tr><th>Severity</th><th>Detector</th><th>Explanation</th><th>Status</th></tr>${al.map(a=>`<tr><td><span class="pill ${a.severity==='critical'||a.severity==='high'?'deny':'flag'}">${esc(a.severity)}</span></td><td><code>${esc(a.detector)}</code></td><td>${esc(a.explanation)}</td><td>${esc(a.status)}</td></tr>`).join('')}</table>`:'None.';
}
async function decide(id,what){const who=prompt('Your name (recorded in the audit log)');if(!who)return;const reason=prompt('Reason');if(!reason)return;await api(`/v1/approvals/${id}/${what}`,{method:'POST',body:JSON.stringify({decided_by:who,reason,ttl_minutes:60})});load()}
async function show(id,el){document.querySelectorAll('.task').forEach(x=>x.classList.remove('sel'));el&&el.classList.add('sel');
 const t=await api(`/v1/tasks/${id}/timeline`);const c=t.contract;
 document.getElementById('timeline').innerHTML=`<div class="row"><div><div class="mut">Purpose</div>${esc(c.purpose)}</div><div><div class="mut">Allowed scopes</div>${c.allowed_scopes.map(s=>`<code>${esc(s)}</code>`).join('<br>')}</div><div><div class="mut">Ceiling</div>${esc(c.sensitivity_ceiling)}</div><div><div class="mut">Taint set</div>${esc(c.touched_groups.join(', ')||'-')}</div><div><div class="mut">Status</div>${esc(c.status)}</div></div>
 <table style="margin-top:12px"><tr><th>#</th><th>Time (UTC)</th><th>Action</th><th>Resource</th><th>Sensitivity</th><th>Decision</th><th>Why</th></tr>
 ${t.events.map(e=>`<tr><td>${e.seq}</td><td class="mut">${esc(e.ts.slice(11,19))}</td><td>${esc(e.kind==='admin'?e.action:(e.tool||e.action))}</td><td><code>${esc(e.resource_uri||'')}</code>${e.snippet_redacted?`<div class="mut"><code>${esc(e.snippet_redacted)}</code></div>`:''}</td><td>${esc(e.resource_sensitivity||'')}</td><td>${pill(e.decision)}</td><td>${esc((e.reasons||[]).join(', '))}</td></tr>`).join('')}</table>`}
if(KEY)load();
</script></body></html>"""
