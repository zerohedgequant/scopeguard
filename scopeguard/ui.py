"""Minimal dashboard: the 'hero screen' (allowed scope vs actual access), alerts, approvals, chain status.

Plain HTML + fetch(), no build step, so the self-hosted image stays one Python
process. Every value from the API goes through esc() before reaching the DOM:
resource URIs are chosen by agents, and an agent steered by prompt injection
could otherwise plant <script> in a compliance officer's browser.
"""
from .company_ui import HTML, JS

_PAGE = r"""<!doctype html>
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
.blocks{background:#163828;color:var(--ok)}.limits,.watches,.partial{background:#3a2e12;color:var(--warn)}.outside,.unknown,.off{background:#222838;color:var(--mut)}.active{background:#163828;color:var(--ok)}
.packs{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px;margin:12px 0}.pack{border:1px solid var(--line);border-radius:8px;padding:10px}
a{color:#8ab4ff}h3{font-size:14px;margin:16px 0 4px}
.card{overflow-x:auto}#threats{color:var(--fg)}
@media(max-width:800px){main{grid-template-columns:minmax(0,1fr)}header{flex-wrap:wrap}header input{min-width:0}.wide td,.wide th{display:block;border:0;padding:2px 6px}.wide th{display:none}.wide tr{display:block;border-bottom:1px solid var(--line);padding:8px 0}}
.chain-ok{color:var(--ok)}.chain-bad{color:var(--bad)}
.act_now{background:#3d1718;color:var(--bad)}.improve,.out_of_date,.running{background:#3a2e12;color:var(--warn)}.ok,.done{background:#163828;color:var(--ok)}.not_checked{background:#222838;color:var(--mut)}
.areas{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px;margin:12px 0}.area{border:1px solid var(--line);border-radius:8px;padding:10px;display:flex;flex-direction:column;gap:6px}.area button{align-self:flex-start;margin-top:auto}
dialog{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:10px;max-width:min(680px,94vw);width:100%}dialog::backdrop{background:#0009}
textarea,input.w,select{width:100%;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:8px;font:inherit}label{display:block;margin:10px 0 4px}ol,ul{margin:6px 0;padding-left:20px}summary{cursor:pointer}
</style></head><body>
<header><h1>ScopeGuard</h1><input id="key" type="password" placeholder="Admin key (sg_admin_...)"><button onclick="save()">Load</button><span id="chain" class="mut"></span></header>
<main>
<section><div class="card"><h2>Task Contracts</h2><div id="tasks" class="mut">Enter your admin key.</div></div>
<div class="card"><h2>Pending wall-crossing approvals</h2><div id="approvals" class="mut">-</div></div></section>
<section style="min-width:0">__COMPANY__<div class="card"><h2>Threat Watch: attacks reported worldwide</h2><div id="threats" class="mut">-</div></div>
<div class="card"><h2>Timeline: allowed scope vs actual access</h2><div id="timeline" class="mut">Pick a task.</div></div>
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
 company().catch(e=>{document.getElementById('company').textContent='Could not load ('+e.message+').'});
 threats().catch(e=>{document.getElementById('threats').textContent='Could not load ('+e.message+').'});
}
const VERDICT={blocks:'Blocks it',limits:'Limits damage',watches:'Early warning',outside:'Not covered',unknown:'No claim'};
const link=t=>/^https?:\/\//.test(t.url||'')?`<a href="${esc(t.url)}" target="_blank" rel="noopener noreferrer">${esc(t.title||t.key)}</a>`:esc(t.title||t.key);
const vp=v=>`<span class="pill ${esc(v)}">${esc(VERDICT[v]||v)}</span>`;
async function threats(){
 const [o,m,w]=await Promise.all([api('/v1/threat-watch'),api('/v1/threat-matches?status=open'),api('/v1/threats?limit=40')]);
 const by={};[...m].sort((a,b)=>String(b.threat.published_at||'').localeCompare(String(a.threat.published_at||''))).forEach(x=>(by[x.subject]=by[x.subject]||[]).push(x));const groups=Object.values(by);
 const bad=o.feeds.filter(f=>f.status!=='ok');const ok=o.feeds.length-bad.length;
 const feeds=!o.feeds_enabled.length?'Live feeds are switched off.':!o.feeds.length?'No feed has loaded yet.':`${ok} of ${o.feeds.length} feeds up to date`+(bad.length?`. Not loading: ${bad.map(f=>esc(f.name)).join(', ')}`:'');
 document.getElementById('threats').innerHTML=`<div>${o.threats} reports in ${o.days} days. ${Object.keys(VERDICT).map(v=>`${vp(v)} ${o.by_verdict[v]}`).join(' ')}</div><div class="${bad.length||!o.feeds.length?'chain-bad':'mut'}">${feeds}</div><div class="mut">${o.malicious_packages_known} reported malicious packages are on the install blocklist</div>
 <h3>Touches what you run</h3>${m.length?`<table class="wide"><tr><th>What</th><th>Attack</th><th>What to do</th><th></th></tr>${groups.slice(0,30).map(g=>{const x=g[0];return `<tr><td><b>${esc(x.subject)}</b><div class="mut">${esc(x.sure)}</div></td><td>${g.slice(0,3).map(y=>`<div>${link(y.threat)}</div>`).join('')}${g.length>3?`<div class="mut">and ${g.length-3} more</div>`:''}${x.threat.due_date?`<div class="mut">Newest: US deadline ${esc(x.threat.due_date)}</div>`:''}</td><td>${esc(x.todo)}${x.response.shield?`<div class="mut">Shield ${esc(x.response.shield_state)}: <code>${esc(x.response.shield)}</code></div>`:''}</td><td><button onclick="closeMatches('${g.map(y=>esc(y.id)).join(',')}')">Mark fixed</button></td></tr>`}).join('')}</table>`:`<div class="mut">${o.watching?`Nothing open for the ${o.watching} items you listed.`:'List the products and packages you run (POST /v1/stack) to be alerted when one is attacked.'}</div>`}
 <h3>Protection packs</h3><div class="packs">${o.packs.map(p=>`<div class="pack"><b>${esc(p.name)}</b> ${pill(p.status)}<div class="mut">${esc(p.stops)}</div>${p.gaps.map(g=>`<div style="color:var(--warn);margin-top:4px">${esc(g)}</div>`).join('')}<div style="margin-top:8px"><button onclick="pack('${esc(p.id)}','${p.status==='off'?'enable':'disable'}')">${p.status==='off'?'Switch on':'Switch off'}</button></div></div>`).join('')}</div>
 <h3>Latest attacks</h3><table class="wide"><tr><th>Date</th><th>Attack</th><th>ScopeGuard</th><th>What we do / what you do</th></tr>${w.map(t=>`<tr><td class="mut" style="white-space:nowrap">${esc(t.published_at.slice(0,10))}</td><td>${link(t)}<div class="mut">${esc(t.publisher)}${t.sorted_by==='headline'?' · sorted by headline':''}</div></td><td>${vp(t.verdict)}</td><td>${esc(t.scopeguard)}<div class="mut">${esc(t.todo)}</div></td></tr>`).join('')}</table>`}
async function closeMatches(ids){ids=ids.split(',');const by=prompt('Your name (recorded in the audit log)');if(!by)return;const reason=prompt(`How were these ${ids.length} reports dealt with?`);if(!reason)return;for(const id of ids)await api(`/v1/threat-matches/${id}`,{method:'PATCH',body:JSON.stringify({status:'resolved',by,reason})});threats()}
async function pack(id,what){const by=prompt(`Your name (recorded in the audit log). This will ${what} the pack.`);if(!by)return;await api(`/v1/packs/${id}/${what}`,{method:'POST',body:JSON.stringify({by})});threats()}
async function decide(id,what){const who=prompt('Your name (recorded in the audit log)');if(!who)return;const reason=prompt('Reason');if(!reason)return;await api(`/v1/approvals/${id}/${what}`,{method:'POST',body:JSON.stringify({decided_by:who,reason,ttl_minutes:60})});load()}
async function show(id,el){document.querySelectorAll('.task').forEach(x=>x.classList.remove('sel'));el&&el.classList.add('sel');
 const t=await api(`/v1/tasks/${id}/timeline`);const c=t.contract;
 document.getElementById('timeline').innerHTML=`<div class="row"><div><div class="mut">Purpose</div>${esc(c.purpose)}</div><div><div class="mut">Allowed scopes</div>${c.allowed_scopes.map(s=>`<code>${esc(s)}</code>`).join('<br>')}</div><div><div class="mut">Ceiling</div>${esc(c.sensitivity_ceiling)}</div><div><div class="mut">Taint set</div>${esc(c.touched_groups.join(', ')||'-')}</div><div><div class="mut">Status</div>${esc(c.status)}</div></div>
 <table style="margin-top:12px"><tr><th>#</th><th>Time (UTC)</th><th>Action</th><th>Resource</th><th>Sensitivity</th><th>Decision</th><th>Why</th></tr>
 ${t.events.map(e=>`<tr><td>${e.seq}</td><td class="mut">${esc(e.ts.slice(11,19))}</td><td>${esc(e.kind==='admin'?e.action:(e.tool||e.action))}</td><td><code>${esc(e.resource_uri||'')}</code>${e.snippet_redacted?`<div class="mut"><code>${esc(e.snippet_redacted)}</code></div>`:''}</td><td>${esc(e.resource_sensitivity||'')}</td><td>${pill(e.decision)}</td><td>${esc((e.reasons||[]).join(', '))}</td></tr>`).join('')}</table>`}
__COMPANY_JS__
if(KEY)load();
</script></body></html>"""

PAGE = _PAGE.replace("__COMPANY__", HTML).replace("__COMPANY_JS__", JS)
