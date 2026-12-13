let breachType="email";
function esc(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function scanURL(){
 const url=document.getElementById("url").value.trim(); if(!url)return;
 const box=document.getElementById("result"); box.innerHTML="<div class='result'>Analyzing URL with AI/ML…</div>";
 const r=await fetch("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url})}); const d=await r.json();
 if(!r.ok){box.innerHTML=`<div class="result danger">${esc(d.error)}</div>`;return}
 box.innerHTML=`<div class="result ${d.verdict==="Phishing"?"danger":"safe"}">
 <div class="verdict">${d.verdict==="Phishing"?"🚨 PHISHING":"🛡️ SAFE"}</div>
 <p><b>${d.confidence}% confidence</b> • ${esc(d.url)}</p>
 <h4>WHY THIS RESULT?</h4><ul>${d.reasons.map(x=>`<li class="reason">${esc(x)}</li>`).join("")}</ul>
 <div class="notice">${d.blocked?"Navigation should be blocked by the Chrome extension.":"No blocking action required."}</div></div>`;
 loadAll();
}
function setType(t){breachType=t;document.getElementById("breachInput").placeholder=t==="email"?"Enter email address":"+91XXXXXXXXXX"}
async function breachCheck(){
 const value=document.getElementById("breachInput").value.trim();if(!value)return;
 const payload=breachType==="email"?{email:value}:{phone:value};
 const r=await fetch("/api/breach-check",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});const d=await r.json();
 document.getElementById("breachResult").innerHTML=`<div class="result ${d.records?"danger":"safe"}"><div class="verdict">${d.records?"⚠️ POTENTIAL EXPOSURE":"✓ NO DEMO EXPOSURE"}</div><p>${esc(d.masked)} — ${esc(d.status)}</p><p class="notice">${esc(d.source)}</p><ul>${d.recommendations.map(x=>`<li class="reason">${esc(x)}</li>`).join("")}</ul></div>`;
}
async function bulkScan(){
 const f=document.getElementById("csv").files[0];if(!f)return;
 const fd=new FormData();fd.append("file",f);
 const r=await fetch("/api/bulk-scan",{method:"POST",body:fd});const d=await r.json();
 if(!r.ok){document.getElementById("bulkResult").innerHTML=`<p class="notice">${esc(d.error)}</p>`;return}
 document.getElementById("bulkResult").innerHTML=`<div class="notice">Scanned ${d.length} URLs. Phishing: ${d.filter(x=>x.verdict==="Phishing").length}</div>`;
}
async function loadAll(){
 const s=await fetch("/api/stats").then(r=>r.json());document.getElementById("blocked").textContent=s.blocked;document.getElementById("scanned").textContent=s.scanned;document.getElementById("protected").textContent="ACTIVE";
 const h=await fetch("/api/history").then(r=>r.json());document.getElementById("historyBody").innerHTML=h.map(x=>`<tr><td>${esc(x.created_at)}</td><td>${esc(x.url.slice(0,75))}</td><td><span class="pill ${x.verdict==="Phishing"?"phish":"safe"}">${esc(x.verdict)}</span></td><td>${x.confidence}%</td></tr>`).join("");
}
loadAll();setType("email");
