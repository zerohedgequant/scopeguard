"""Dashboard part for the company check and the analyst. Same rule as ui.py: every value goes through
esc(), because findings quote log lines and web addresses that attackers wrote."""

HTML = """<div class="card"><h2>Company check: how safe is the whole company?</h2><div id="company" class="mut">-</div></div>
<div class="card"><h2>Security analyst</h2><div id="analyst" class="mut">-</div></div>
<dialog id="dlg"><div id="dlgbody"></div></dialog>"""

JS = r"""
const $=id=>document.getElementById(id);
const AREA={act_now:'Act now',improve:'Improve',ok:'No open findings',not_checked:'Not checked',out_of_date:'Check again'};
const sev=s=>`<span class="pill ${s==='critical'||s==='high'?'deny':s==='medium'?'flag':'recorded'}">${esc(s)}</span>`;
const DO={people:'Upload user list',domains:'Add domains',software:'Upload lock file or SBOM',basics:'Answer questions',signin:'Upload sign-in log',web:'Upload access log'};
let FIND=[];
async function send(path,opt){const r=await fetch(path,{method:'POST',...opt,headers:{'Authorization':'Bearer '+KEY,...(opt.headers||{})}});const j=await r.json().catch(()=>({}));
 if(!r.ok)throw new Error(typeof j.detail==='string'?j.detail:j.detail?j.detail.map(d=>d.msg).join('; '):'error '+r.status);return j}
async function company(){
 const [o,f]=await Promise.all([api('/v1/company'),api('/v1/findings')]);FIND=f;
 $('company').className='';
 $('company').innerHTML=`<div class="areas">${o.areas.map(a=>{const n=Object.entries(a.open).filter(x=>x[1]);const notes=a.checks.flatMap(c=>c.notes);
  return `<div class="area"><div><b>${esc(a.name)}</b> <span class="pill ${esc(a.status)}">${esc(AREA[a.status]||a.status)}</span></div>
  <div class="mut">${n.length?n.map(([k,v])=>`${v} ${esc(k)}`).join(', '):a.checked_at?`Last checked ${esc(a.checked_at.slice(0,10))}`:esc(a.how)}</div>
  ${a.failed.length?`<div style="color:var(--warn)">Could not finish: ${esc(a.failed.map(x=>x.split(':').slice(1).join(':')||x).join(', '))}</div>`:''}
  ${notes.length?`<details class="mut"><summary>${notes.length} note${notes.length>1?'s':''}</summary><ul>${notes.slice(0,10).map(x=>`<li>${esc(x)}</li>`).join('')}</ul></details>`:''}
  <button onclick="ask('${esc(a.id)}')">${esc(DO[a.id]||'Check')}</button></div>`}).join('')}</div>
 ${f.length?`<table class="wide"><tr><th></th><th>Finding</th><th>What to do</th><th></th></tr>${f.slice(0,40).map((x,i)=>`<tr><td>${sev(x.severity)}</td><td><b>${esc(x.title)}</b><div>${esc(x.subject)}</div><div class="mut">${esc(x.why)}</div></td><td>${esc(x.fix)}</td><td><button onclick="finding(${i})">Details</button></td></tr>`).join('')}</table>${f.length>40?`<div class="mut">and ${f.length-40} more</div>`:''}`:`<div class="mut">No open findings${o.areas.some(a=>a.status==='not_checked')?' yet. Areas marked "Not checked" are unknown, not safe.':'.'}</div>`}
 <details class="mut" style="margin-top:10px"><summary>What ScopeGuard does not cover</summary><ul>${o.not_covered.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></details>`;
 await analyst(o.analyst_mode);
}
function show_dlg(html){$('dlgbody').innerHTML=html;$('dlg').showModal()}
const CLOSE=`<button onclick="$('dlg').close()">Close</button>`;
function evidence(ev){return Object.entries(ev).filter(([k,v])=>v!==null&&v!==''&&!(Array.isArray(v)&&!v.length)).map(([k,v])=>`<div style="margin-top:8px"><div class="mut">${esc(k.replace(/_/g,' '))}</div>${Array.isArray(v)?v.map(x=>`<div><code style="overflow-wrap:anywhere">${esc(x)}</code></div>`).join(''):`<code style="overflow-wrap:anywhere">${esc(v===true?'yes':v===false?'no':v)}</code>`}</div>`).join('')}
function finding(i){const x=FIND[i];show_dlg(`<h3>${sev(x.severity)} ${esc(x.title)}</h3><div>${esc(x.subject)}</div><p>${esc(x.why)}</p><p><b>What to do:</b> ${esc(x.fix)}</p>${evidence(x.evidence)}
 <label>Your name</label><input class="w" id="fby"><label>What did you do or decide?</label><input class="w" id="freason"><div id="ferr" class="chain-bad"></div>
 <p><button onclick="close_f(${i},'resolved')">Fixed</button> <button onclick="close_f(${i},'accepted')">Accept the risk</button> <button onclick="close_f(${i},'false_alarm')">False alarm</button> ${CLOSE}</p>`)}
async function close_f(i,status){const by=$('fby').value.trim(),reason=$('freason').value.trim();if(!by||reason.length<3){$('ferr').textContent='Fill in both fields; they go into the audit log.';return}
 try{await api('/v1/findings/'+FIND[i].id,{method:'PATCH',body:JSON.stringify({status,by,reason})});$('dlg').close();company()}catch(e){$('ferr').textContent='Not saved ('+e.message+').'}}
const FILES={people:['Upload your user list','Microsoft 365 user registration report, Google Workspace user download, or a CSV with email, admin, mfa, active, last_login.','accounts'],
 software:['Upload the parts list of an application','package-lock.json, requirements.txt, poetry.lock, uv.lock, or a CycloneDX JSON file.',''],
 signin:['Upload a sign-in log','Microsoft 365 (JSON or CSV), Google login report (JSON), Linux auth.log, or a CSV with time, user, ip, result. The log is read once and not stored.','log'],
 web:['Upload a web server access log','Apache or nginx, common or combined format. The log is read once and not stored.','log']};
async function ask(area){
 if(area==='basics'){const b=await api('/v1/company/basics');show_dlg(`<h3>Basic safeguards</h3><div class="mut">${esc(b.note)}</div>${b.questions.map(q=>`<label for="q_${esc(q.id)}">${esc(q.question)}</label><select id="q_${esc(q.id)}" data-q="${esc(q.id)}">${[['','-'],['yes','Yes'],['no','No'],['unknown','Not sure']].map(([v,t])=>`<option value="${v}" ${q.answer===v?'selected':''}>${t}</option>`).join('')}</select>`).join('')}<label>Your name</label><input class="w" id="bby"><div id="aerr" class="chain-bad"></div><p><button onclick="save_basics()">Save answers</button> ${CLOSE}</p>`);return}
 if(area==='domains'){show_dlg(`<h3>Check your domains</h3><div class="mut">Only domains you own. ScopeGuard reads public records and your home page, today and once a day from now on.</div><label>Domains, one per line</label><textarea id="doms" rows="4" placeholder="example.com"></textarea><div id="aerr" class="chain-bad"></div><p><button id="go" onclick="save_domains()">Check</button> ${CLOSE}</p>`);return}
 const [t,d,n]=FILES[area];show_dlg(`<h3>${t}</h3><div class="mut">${d}</div><label>File</label><input class="w" type="file" id="file"><label>${area==='software'?'Name of the application':'Name of the source'}</label><input class="w" id="fname" value="${n}" placeholder="${area==='software'?'loan-app':''}"><div id="aerr" class="chain-bad"></div><p><button id="go" onclick="upload('${area}')">Check</button> ${CLOSE}</p>`)}
async function busy(fn){const b=$('go');if(b){b.disabled=true;b.textContent='Checking...'}try{await fn();$('dlg').close();company()}catch(e){$('aerr').textContent=e.message;if(b){b.disabled=false;b.textContent='Check'}}}
function save_basics(){const answers={};document.querySelectorAll('[data-q]').forEach(s=>{if(s.value)answers[s.dataset.q]=s.value});const by=$('bby').value.trim();if(!by){$('aerr').textContent='Fill in your name.';return}
 busy(()=>send('/v1/company/basics',{body:JSON.stringify({answers,by}),headers:{'Content-Type':'application/json'}}))}
function save_domains(){const domains=$('doms').value.split(/[\s,]+/).filter(Boolean);busy(()=>send('/v1/company/domains',{body:JSON.stringify({domains}),headers:{'Content-Type':'application/json'}}))}
function upload(area){const f=$('file').files[0];if(!f){$('aerr').textContent='Choose a file.';return}
 let name=$('fname').value.trim();const clean=f.name.replace(/[^\w .@()+-]/g,'_');name=area==='software'?(name?name+'/':'')+clean:name||'log';
 const path={people:'people',software:'software',signin:'logs/signin',web:'logs/web'}[area];busy(()=>send(`/v1/company/${path}?name=${encodeURIComponent(name)}`,{body:f}))}
let CASE=null;
async function analyst(mode){
 const cs=await api('/v1/cases?limit=5');CASE=cs.length?await api('/v1/cases/'+cs[0].id):null;const c=CASE;
 $('analyst').className='';
 $('analyst').innerHTML=`<div class="mut">${mode==='model'?'A Claude model reads everything above, connects it and proposes a plan. Personal data is replaced before it is sent.':'Uses fixed rules; nothing leaves this server. To let a Claude model investigate and answer questions, set analyst_mode to "model".'} It never acts by itself: you approve each step.</div>
 <div class="row" style="gap:8px;margin:10px 0">${mode==='model'?`<input class="w" id="cq" style="flex:1;min-width:200px" placeholder="Ask something, or leave empty for a full review">`:''}<button onclick="investigate()" ${c&&c.status==='running'?'disabled':''}>${c&&c.status==='running'?'Investigating...':'Investigate now'}</button></div><div id="cerr" class="chain-bad"></div>${c?case_html(c):''}`;
 if(c&&c.status==='running')setTimeout(()=>analyst(mode).catch(()=>{}),3000)}
function case_html(c){const r=c.report||{};if(c.status!=='done')return `<div>${pill(c.status)} ${esc(c.note||'')}</div>`;
 return `<div>${sev(r.risk)} <b>${esc(r.summary)}</b></div>${c.question?`<div class="mut">Question: ${esc(c.question)}</div>`:''}${c.note?`<div style="color:var(--warn)">${esc(c.note)}</div>`:''}
 ${c.actions.length?`<h3>Plan</h3><table class="wide">${c.actions.map(a=>`<tr><td>${a.n+1}</td><td><b>${esc(a.title)}</b><div class="mut">${esc(a.why)}</div><ol>${a.steps.map(s=>`<li>${esc(s)}</li>`).join('')}</ol>${a.kind==='manual'?'':`<div class="mut">ScopeGuard does this one after you approve it.</div>`}</td><td style="white-space:nowrap">${a.status==='proposed'||a.status==='accepted'?`${a.status==='accepted'?`<div class="mut">Taken by ${esc(a.by)}</div>`:`<button onclick="act(${a.n},'approve')">${a.kind==='manual'?'I will do it':'Approve'}</button> `}${a.kind==='manual'?`<button onclick="act(${a.n},'done')">Done</button> `:''}<button onclick="act(${a.n},'reject')">No</button>`:`${pill(a.status)}<div class="mut">${esc(a.by)}</div>`}</td></tr>`).join('')}</table>`:''}
 ${r.points.length?`<h3>Why</h3><ul>${r.points.map(p=>`<li>${esc(p.text)} <span class="mut">(${p.evidence.length} piece${p.evidence.length>1?'s':''} of evidence)</span></li>`).join('')}</ul>`:''}
 ${r.unknowns.length?`<details class="mut"><summary>What this report does not know</summary><ul>${r.unknowns.map(u=>`<li>${esc(u)}</li>`).join('')}</ul></details>`:''}
 <div class="mut">Written by ${c.engine==='rules'?'fixed rules':esc(c.engine)} on ${esc(c.created_at.slice(0,10))}</div>`}
async function investigate(){const by=prompt('Your name (recorded in the audit log)');if(!by)return;const q=$('cq')?$('cq').value:'';
 try{await send('/v1/cases',{body:JSON.stringify({question:q,by}),headers:{'Content-Type':'application/json'}});company()}catch(e){$('cerr').textContent=e.message}}
async function act(n,decision){const by=prompt('Your name (recorded in the audit log)');if(!by)return;const reason=prompt('A short reason or note');if(!reason)return;
 try{await send(`/v1/cases/${CASE.id}/actions/${n}`,{body:JSON.stringify({decision,by,reason}),headers:{'Content-Type':'application/json'}});company()}catch(e){$('cerr').textContent=e.message}}
"""
