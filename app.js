const $ = (id) => document.getElementById(id);
const alerts = Array.isArray(window.ALERTS) ? window.ALERTS : [];
let filtered = [...alerts];

function severity(level) {
  if (level >= 12) return "high";
  if (level >= 7) return "medium";
  return "low";
}
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function dateValue(value) {
  if (!value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}
function formatTime(value) {
  const d = dateValue(value);
  return d ? d.toLocaleString([], {month:"short", day:"2-digit", hour:"2-digit", minute:"2-digit", second:"2-digit"}) : "—";
}
function unique(values) { return [...new Set(values.filter(Boolean))]; }

function renderStats() {
  $("total-alerts").textContent = alerts.length.toLocaleString();
  $("high-alerts").textContent = alerts.filter(a => Number(a.level) >= 12).length.toLocaleString();
  $("endpoint-count").textContent = unique(alerts.map(a => a.agent || a.computer)).length;
  $("mitre-count").textContent = unique(alerts.flatMap(a => a.mitre || [])).length;
  $("nav-alert-count").textContent = alerts.length > 999 ? "999+" : alerts.length;
}
function renderSeverity() {
  const groups = [
    {name:"High · 12–15",key:"high"},
    {name:"Medium · 7–11",key:"medium"},
    {name:"Low · 0–6",key:"low"}
  ];
  const counts = groups.map(g => ({...g,count:alerts.filter(a => severity(Number(a.level)||0)===g.key).length}));
  const max = Math.max(1,...counts.map(x=>x.count));
  $("severity-bars").innerHTML = counts.map(x => `<div class="sev-row"><span>${x.name}</span><div class="track"><div class="fill ${x.key}" style="width:${(x.count/max)*100}%"></div></div><b>${x.count}</b></div>`).join("");
}
function renderChart() {
  const canvas = $("activity-chart"), empty = $("chart-empty");
  const dated = alerts.map(a=>dateValue(a.timestamp)).filter(Boolean);
  if (!dated.length) { canvas.style.display="none"; empty.style.display="flex"; return; }
  canvas.style.display="block"; empty.style.display="none";
  const counts = {};
  dated.forEach(d=>{const key=d.toLocaleDateString([], {month:"short",day:"numeric"});counts[key]=(counts[key]||0)+1;});
  const entries = Object.entries(counts).slice(-12);
  const rect = canvas.getBoundingClientRect(), dpr = window.devicePixelRatio||1;
  canvas.width = Math.max(300,rect.width)*dpr; canvas.height = Math.max(140,rect.height)*dpr;
  const ctx=canvas.getContext("2d");ctx.scale(dpr,dpr);
  const w=canvas.width/dpr,h=canvas.height/dpr,p={l:25,r:12,t:12,b:27};
  const max=Math.max(1,...entries.map(e=>e[1]));
  ctx.font="9px DM Sans";ctx.strokeStyle="#27364d";ctx.fillStyle="#7f90aa";ctx.lineWidth=1;
  for(let i=0;i<4;i++){const y=p.t+(h-p.t-p.b)*i/3;ctx.beginPath();ctx.moveTo(p.l,y);ctx.lineTo(w-p.r,y);ctx.stroke();ctx.fillText(Math.round(max*(1-i/3)),2,y+3);}
  const step=(w-p.l-p.r)/Math.max(1,entries.length-1), pts=entries.map((e,i)=>({x:p.l+i*step,y:h-p.b-(e[1]/max)*(h-p.t-p.b)}));
  if(pts.length){ctx.beginPath();pts.forEach((pt,i)=>i?ctx.lineTo(pt.x,pt.y):ctx.moveTo(pt.x,pt.y));ctx.strokeStyle="#52d6c7";ctx.lineWidth=2;ctx.stroke();pts.forEach(pt=>{ctx.beginPath();ctx.arc(pt.x,pt.y,3,0,Math.PI*2);ctx.fillStyle="#52d6c7";ctx.fill();});}
  ctx.fillStyle="#7f90aa";ctx.textAlign="center";
  entries.forEach((e,i)=>{if(entries.length<=7||i%Math.ceil(entries.length/7)===0||i===entries.length-1)ctx.fillText(e[0],p.l+i*step,h-7);});
}
function populateAgents() {
  const select=$("agent-filter"), current=select.value;
  const agents=unique(alerts.map(a=>a.agent||a.computer)).sort();
  select.innerHTML='<option value="all">All endpoints</option>'+agents.map(a=>`<option value="${esc(a)}">${esc(a)}</option>`).join("");
  if(agents.includes(current))select.value=current;
}
function renderTable() {
  const q=$("search-input").value.toLowerCase().trim(), sev=$("severity-filter").value, agent=$("agent-filter").value;
  filtered=alerts.filter(a=>{
    const hay=[a.rule_id,a.description,a.agent,a.computer,a.user,a.subject_user,a.target_user,a.image,a.command_line,a.parent_image,a.target_file,(a.mitre||[]).join(" ")].join(" ").toLowerCase();
    return (!q||hay.includes(q))&&(sev==="all"||severity(Number(a.level)||0)===sev)&&(agent==="all"||(a.agent||a.computer)===agent);
  }).sort((a,b)=>(dateValue(b.timestamp)?.getTime()||0)-(dateValue(a.timestamp)?.getTime()||0));
  $("alerts-body").innerHTML=filtered.slice(0,150).map((a,i)=>{
    const lvl=Number(a.level)||0, tags=(a.mitre||[]).slice(0,2).map(t=>`<span class="mitre-chip">${esc(t)}</span>`).join("")||"—";
    return `<tr><td class="time-cell">${esc(formatTime(a.timestamp))}</td><td><div class="rule-title">${esc(a.description||"Wazuh alert")}</div><span class="rule-id">Rule ${esc(a.rule_id||"—")} · Event ${esc(a.event_id||"—")}</span></td><td class="endpoint">${esc(a.agent||a.computer||"—")}</td><td><span class="level ${severity(lvl)}">${lvl}</span></td><td>${tags}</td><td><button class="detail-btn" data-index="${i}">Inspect ↗</button></td></tr>`;
  }).join("");
  $("visible-count").textContent=`${filtered.length} alerts`;
  $("table-summary").textContent=`Showing ${Math.min(filtered.length,150)} of ${filtered.length} matching alerts`;
  $("table-empty").classList.toggle("show",filtered.length===0);
  $("alerts-body").querySelectorAll("[data-index]").forEach(btn=>btn.addEventListener("click",()=>showDetails(filtered[Number(btn.dataset.index)])));
}
function renderMitre() {
  const map=new Map();
  alerts.forEach(a=>(a.mitre||[]).forEach((id,i)=>{if(!map.has(id))map.set(id,{id,tactic:(a.tactic||[])[i]||"Mapped by Wazuh",tech:(a.technique||[])[i]||"",count:0});map.get(id).count++;}));
  const items=[...map.values()].sort((a,b)=>b.count-a.count);
  $("mitre-list").innerHTML=items.length?items.map(x=>`<div class="mitre-item"><strong>${esc(x.id)} · ${x.count} alert${x.count===1?"":"s"}</strong><small>${esc(x.tech||x.tactic)}</small></div>`).join(""):'<div class="empty-state show">No MITRE technique data found in this export.</div>';
}
function field(label,value,wide=false){return `<div class="detail-field ${wide?"wide":""}"><label>${esc(label)}</label><div>${esc(value||"—")}</div></div>`;}
function showDetails(a) {
  $("detail-title").textContent=`Rule ${a.rule_id||"—"} · Level ${a.level??"—"}`;
  const mitre=[...(a.mitre||[])].join(", ");
  $("detail-content").innerHTML=`<div class="detail-grid">
    ${field("DESCRIPTION",a.description,true)}${field("TIMESTAMP",a.timestamp)}
    ${field("ENDPOINT",a.agent||a.computer)}${field("EVENT ID",a.event_id)}
    ${field("SEVERITY",`${a.level} / 15`)}${field("MITRE ATT&CK",mitre)}
    ${field("TACTIC",(a.tactic||[]).join(", "))}${field("TECHNIQUE",(a.technique||[]).join(", "))}
    ${field("USER",a.user)}${field("SUBJECT USER",a.subject_user)}
    ${field("TARGET USER",a.target_user)}${field("CHANNEL",a.channel)}
    ${field("PROCESS IMAGE",a.image,true)}${field("COMMAND LINE",a.command_line,true)}
    ${field("PARENT PROCESS",a.parent_image,true)}${field("PARENT COMMAND LINE",a.parent_command_line,true)}
    ${field("TARGET FILE",a.target_file,true)}${field("LOGON ID",a.logon_id)}
    </div>`;
  $("detail-dialog").showModal();
}
function refresh(){renderStats();renderSeverity();renderChart();populateAgents();renderTable();renderMitre();}
$("search-input").addEventListener("input",renderTable);
$("severity-filter").addEventListener("change",renderTable);
$("agent-filter").addEventListener("change",renderTable);
$("refresh-btn").addEventListener("click",()=>location.reload());
$("close-dialog").addEventListener("click",()=>$("detail-dialog").close());
$("detail-dialog").addEventListener("click",e=>{if(e.target===$("detail-dialog"))$("detail-dialog").close();});
window.addEventListener("resize",renderChart);
refresh();
