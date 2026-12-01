"""The single local page. No external requests: all CSS and JS is inline. Untrusted text (code,
evidence) is only ever inserted with textContent, except highlight spans, which come from the
server's escaped Pygments output."""

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Code review</title>
<style>
:root{--bg:#fff;--fg:#1c1f26;--mut:#5b6472;--line:#d9dde4;--card:#f6f7f9;--hi:#fff3c4;--acc:#2457d6;--err:#b3261e;
--k:#8a2be2;--s:#0b7a3b;--c:#6b7280;--n:#a3470c}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e6e8ec;--mut:#9aa3b2;--line:#2c313a;--card:#1c2026;
--hi:#4a4220;--acc:#7aa2ff;--err:#ff8a80;--k:#c792ea;--s:#7fd48f;--c:#8b93a3;--n:#f2a65a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:1000px;margin:0 auto;padding:16px}
h1{font-size:18px;margin:0 0 4px}.mut{color:var(--mut)}
.bar{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-bottom:12px}
pre{margin:0;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:auto;font:13px/1.45 ui-monospace,Consolas,monospace}
.ln{display:grid;grid-template-columns:52px 1fr}.ln>span:first-child{color:var(--mut);text-align:right;padding-right:10px;user-select:none}
.ln.t{background:var(--hi)}.ln>span:last-child{white-space:pre;padding-right:12px}
.k,.kd,.kn,.kr,.kt,.kc{color:var(--k)}.s,.s1,.s2,.sd,.sa,.sb,.sc,.se,.sh,.si,.sr,.sx{color:var(--s)}
.c,.c1,.cm,.cs,.cp,.ch{color:var(--c);font-style:italic}.m,.mi,.mf,.mh,.mo{color:var(--n)}
form{display:grid;gap:12px;margin-top:14px}fieldset{border:1px solid var(--line);border-radius:8px;padding:10px 12px}
legend{padding:0 6px;color:var(--mut)}label{display:inline-flex;gap:6px;align-items:center;margin-right:14px}
input[type=text],textarea,select{width:100%;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);font:inherit}
button{padding:9px 16px;border-radius:6px;border:1px solid var(--acc);background:var(--acc);color:#fff;font:inherit;cursor:pointer}
button.alt{background:transparent;color:var(--acc)}button:disabled{opacity:.5}
.err{color:var(--err)}.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px;margin:8px 0}
.two{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:700px){.two{grid-template-columns:1fr}}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left}
</style></head><body><main id="app"><p class="mut">Loading&hellip;</p></main>
<script>
const TOKEN="__TOKEN__", ROLE="__ROLE__";
const app=document.getElementById("app");
const el=(t,a={},...kids)=>{const e=document.createElement(t);for(const[k,v]of Object.entries(a)){if(k==="class")e.className=v;else if(k.startsWith("on"))e.addEventListener(k.slice(2),v);else e.setAttribute(k,v)}
 for(const c of kids)e.append(c);return e};
async function api(path,body){const r=await fetch(path,{method:body?"POST":"GET",headers:{"X-Token":TOKEN,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined});
 const j=await r.json();if(!r.ok)throw new Error(j.error||r.statusText);return j}
function codeBlock(v){const pre=el("pre");v.lines.forEach((h,i)=>{const n=v.code_start+i,t=n>=v.target[0]&&n<=v.target[1];
 const row=el("div",{class:"ln"+(t?" t":"")});const num=el("span");num.textContent=n;const code=el("span");code.innerHTML=h;row.append(num,code);pre.append(row)});return pre}
const radio=(name,vals,cur)=>{const f=el("fieldset");f.append(el("legend",{},name));for(const[v,l]of vals){const i=el("input",{type:"radio",name,value:v});if(cur===v)i.checked=true;f.append(el("label",{},i,l))}return f};
async function reviewer(){
 const nx=await api("/api/next");const p=nx.progress;
 const head=el("div",{class:"bar"},el("div",{},el("h1",{},"Is this code vulnerable?"),el("span",{class:"mut"},"Judge the code only. Do not run the scanner.")),el("span",{class:"mut"},`${p.reviewed} of ${p.total} reviewed`));
 app.replaceChildren(head);
 if(!nx.id){app.append(el("div",{class:"card"},"Nothing left to review. Thank you."));return}
 const v=await api("/api/location?id="+encodeURIComponent(nx.id));
 app.append(el("div",{class:"mut"},`${v.path} · ${v.language} · highlighted lines are the region to judge`),codeBlock(v));
 const f=el("form");const msg=el("p",{class:"err"});
 f.append(radio("verdict",[["vulnerable","Vulnerable"],["not_vulnerable","Not vulnerable"],["unsure","Unsure"]],v.mine&&v.mine.verdict));
 const cwe=el("input",{type:"text",name:"cwe",placeholder:"e.g. CWE-89 (required if vulnerable)"});if(v.mine&&v.mine.cwe)cwe.value=v.mine.cwe;
 f.append(el("label",{},"CWE ",cwe));
 f.append(radio("confidence",[["certain","Certain"],["probable","Probable"]],v.mine?v.mine.confidence:"certain"));
 const reach=el("input",{type:"checkbox",name:"reachable"});reach.checked=!v.mine||v.mine.reachable;
 const leak=el("input",{type:"checkbox",name:"leak"});leak.checked=!!(v.mine&&v.mine.leak);
 f.append(el("div",{},el("label",{},reach,"Reachable from user input"),el("label",{},leak,"The code or comments give the answer away")));
 const ev=el("textarea",{rows:"4",name:"evidence",placeholder:"Why? Explain the data flow or why it is safe."});ev.value=v.mine?v.mine.evidence:"";
 f.append(ev,el("div",{},el("button",{type:"submit"},"Save and next")),msg);
 f.addEventListener("submit",async e=>{e.preventDefault();const d=new FormData(f);
  try{await api("/api/review",{id:v.id,verdict:d.get("verdict"),cwe:cwe.value,confidence:d.get("confidence"),reachable:reach.checked,leak:leak.checked,evidence:ev.value});reviewer()}
  catch(x){msg.textContent=x.message}});
 app.append(f)}
async function adjudicator(id){
 const d=await api("/api/disputes");const open=d.disputes.filter(x=>!x.resolved).length;
 app.replaceChildren(el("div",{class:"bar"},el("div",{},el("h1",{},"Disputes"),el("span",{class:"mut"},"Both reviewers' answers are shown side by side. Original reviews are never changed.")),el("span",{class:"mut"},`${open} unresolved of ${d.disputes.length}`)));
 if(!d.disputes.length){app.append(el("div",{class:"card"},"No disputes."));return}
 const t=el("table");t.append(el("tr",{},el("th",{},"Location"),el("th",{},"File"),el("th",{},"Status"),el("th",{})));
 for(const x of d.disputes){const b=el("button",{class:"alt",onclick:()=>detail(x.id)},x.resolved?"View":"Adjudicate");
  t.append(el("tr",{},el("td",{},x.id),el("td",{},x.path),el("td",{},x.resolved?"resolved":"unresolved"),el("td",{},b)))}
 app.append(t)}
async function detail(id){
 const v=await api("/api/dispute?id="+encodeURIComponent(id));
 app.replaceChildren(el("div",{class:"bar"},el("h1",{},"Adjudicate"),el("button",{class:"alt",onclick:()=>adjudicator()},"Back")),
  el("div",{class:"mut"},`${v.path} · ${v.language}`),codeBlock(v));
 const two=el("div",{class:"two"});
 for(const r of v.reviews){const c=el("div",{class:"card"});c.append(el("strong",{},r.label));
  for(const[k,val]of [["Verdict",r.verdict],["CWE",r.cwe||"-"],["Confidence",r.confidence],["Reachable",r.reachable?"yes":"no"],["Evidence",r.evidence||"-"]]){const p=el("div",{});p.textContent=k+": "+val;c.append(p)}two.append(c)}
 app.append(two);
 if(v.adjudication){const c=el("div",{class:"card"});c.textContent=`Resolved: ${v.adjudication.verdict} ${v.adjudication.cwe||""} - ${v.adjudication.rationale}`;app.append(c);return}
 const f=el("form");const msg=el("p",{class:"err"});
 f.append(radio("verdict",[["vulnerable","Vulnerable"],["not_vulnerable","Not vulnerable"],["unsure","Unsure"]]));
 const cwe=el("input",{type:"text",placeholder:"CWE (required if vulnerable)"});f.append(el("label",{},"CWE ",cwe));
 f.append(radio("confidence",[["certain","Certain"],["probable","Probable"]],"certain"));
 const why=el("textarea",{rows:"3",placeholder:"Rationale (required)"});
 f.append(why,el("div",{},el("button",{type:"submit"},"Record adjudication")),msg);
 f.addEventListener("submit",async e=>{e.preventDefault();const d=new FormData(f);
  try{await api("/api/adjudicate",{id,verdict:d.get("verdict"),cwe:cwe.value,confidence:d.get("confidence"),rationale:why.value});adjudicator()}catch(x){msg.textContent=x.message}});
 app.append(f)}
(ROLE==="reviewer"?reviewer:adjudicator)().catch(e=>{app.replaceChildren(el("p",{class:"err"},e.message))});
</script></body></html>
"""
