package report

import (
	"encoding/json"
	"html/template"
	"io"
)

// WriteHTML writes a self-contained dashboard (no external assets).
func (r *Report) WriteHTML(w io.Writer) error {
	data, err := json.Marshal(r) // json.Marshal escapes <, > and & so this is safe inside <script>
	if err != nil {
		return err
	}
	waves, _ := json.Marshal(Waves)
	return htmlTmpl.Execute(w, map[string]any{
		"R": r, "Data": template.JS(data), "Waves": template.JS(waves),
	})
}

var htmlTmpl = template.Must(template.New("r").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Post-Quantum Migration Report · pqscan</title>
<style>
:root{--bg:#0b1020;--panel:#121a30;--panel2:#18223d;--ink:#e7ecf7;--mute:#93a0bd;--line:#26314f;
--crit:#ef4444;--high:#f97316;--med:#eab308;--low:#3b82f6;--info:#22c55e;--accent:#7c9cff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{padding:28px 36px;background:linear-gradient(120deg,#16204a,#0b1020 70%);border-bottom:1px solid var(--line)}
header h1{margin:0;font-size:24px;letter-spacing:.2px}header p{margin:6px 0 0;color:var(--mute)}
main{padding:24px 36px;max-width:1400px;margin:auto}
.grid{display:grid;gap:16px}.g4{grid-template-columns:repeat(auto-fit,minmax(210px,1fr))}.g2{grid-template-columns:repeat(auto-fit,minmax(420px,1fr))}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}
.card h2{margin:0 0 12px;font-size:15px;color:var(--mute);font-weight:600;text-transform:uppercase;letter-spacing:.6px}
.big{font-size:34px;font-weight:700}.sub{color:var(--mute);font-size:13px}
.gauge{width:100%;height:12px;border-radius:6px;background:#26314f;overflow:hidden;margin-top:10px}.gauge>div{height:100%;background:linear-gradient(90deg,var(--crit),var(--med),var(--info))}
.bar{display:flex;align-items:center;gap:10px;margin:6px 0}.bar .l{width:150px;color:var(--mute);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar .t{flex:1;background:#1d2747;border-radius:4px;height:16px;overflow:hidden}.bar .t>div{height:100%;border-radius:4px}
.bar .n{width:48px;text-align:right;font-variant-numeric:tabular-nums}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#0b1020}
.critical{background:var(--crit)}.high{background:var(--high)}.medium{background:var(--med)}.low{background:var(--low);color:#fff}.info{background:var(--info)}
.q{font-size:12px;padding:1px 7px;border-radius:6px;border:1px solid var(--line);color:var(--mute)}
.q.safe,.q.hybrid{color:var(--info);border-color:#1f5f3a}.q.vulnerable{color:#fca5a5;border-color:#6b2121}
.wave{border-left:3px solid var(--accent);padding:4px 0 4px 14px;margin:14px 0}.wave h3{margin:0;font-size:15px}.wave p{margin:4px 0;color:var(--mute)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mute);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.5px;position:sticky;top:0;background:var(--panel)}
td code{color:#c7d2fe;font-size:12.5px;word-break:break-all}.ev{color:var(--mute);font-family:ui-monospace,Consolas,monospace;font-size:12px;margin-top:3px;word-break:break-all}
.controls{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:12px}.controls input,.controls select{background:var(--panel2);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.controls input{flex:1;min-width:220px}.scroll{max-height:720px;overflow:auto}
footer{color:var(--mute);text-align:center;padding:24px;font-size:12px}
.pill{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:2px 10px;margin:2px;font-size:12px}
</style></head><body>
<header><h1>Post-Quantum Migration Report</h1>
<p>{{.R.Tool}} {{.R.Version}} · generated {{.R.Generated.Format "2006-01-02 15:04 UTC"}} · {{range .R.Targets}}<span class="pill">{{.}}</span>{{end}}</p></header>
<main>
<div class="grid g4" id="cards"></div>
<div class="grid g2" style="margin-top:16px">
 <div class="card"><h2>By severity</h2><div id="sev"></div></div>
 <div class="card"><h2>Algorithms in use</h2><div id="alg"></div></div>
</div>
<div class="card" style="margin-top:16px" id="endpoints-card"><h2>Endpoints</h2><div id="endpoints"></div></div>
<div class="card" style="margin-top:16px"><h2>Migration plan</h2><div id="waves"></div></div>
<div class="card" style="margin-top:16px"><h2>Findings</h2>
 <div class="controls">
  <input id="q" placeholder="Filter by file, algorithm, rule or message…">
  <select id="fsev"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>
  <select id="fsrc"><option value="">All sources</option><option>code</option><option>certificate</option><option>key</option><option>tls</option><option>ssh</option></select>
  <select id="ftest"><option value="">Incl. tests</option><option value="no">Exclude tests</option></select>
 </div>
 <div class="sub" id="count"></div>
 <div class="scroll"><table><thead><tr><th>Severity</th><th>Location</th><th>Algorithm</th><th>Usage</th><th>Finding</th></tr></thead><tbody id="rows"></tbody></table></div>
</div>
</main>
<footer>pqscan · FIPS 203 / 204 / 205 · NIST IR 8547 (deprecate 2030, disallow 2035)</footer>
<script>
const R={{.Data}}, WAVES={{.Waves}};
const S=R.summary, $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const sevs=["critical","high","medium","low","info"], col={critical:"var(--crit)",high:"var(--high)",medium:"var(--med)",low:"var(--low)",info:"var(--info)"};
const card=(t,v,s,extra="")=>'<div class="card"><h2>'+t+'</h2><div class="big">'+v+'</div><div class="sub">'+s+'</div>'+extra+'</div>';
$("cards").innerHTML=
 card("Quantum readiness",S.readiness_score+"<span class=sub> / 100</span>","share of crypto uses already quantum-safe",'<div class="gauge"><div style="width:'+S.readiness_score+'%"></div></div>')+
 card("Crypto uses found",S.total,(S.in_tests||0)+" in test code")+
 card("Need migration",S.actionable,(S.by_severity.critical||0)+" critical · "+(S.by_severity.high||0)+" high")+
 card("PQ key exchange",S.key_exchange_pq+" / "+S.key_exchange_total,"key exchanges already hybrid / post-quantum")+
 (R.code_stats?card("Files scanned",R.code_stats.files,R.code_stats.lines.toLocaleString()+" lines · "+(R.code_stats.duration_ns/1e6).toFixed(0)+" ms"):"");
const bars=(el,items,colorFn)=>{const m=Math.max(1,...items.map(x=>x[1]));$(el).innerHTML=items.map(([k,v])=>'<div class="bar"><div class="l" title="'+esc(k)+'">'+esc(k)+'</div><div class="t"><div style="width:'+(100*v/m)+'%;background:'+colorFn(k)+'"></div></div><div class="n">'+v+'</div></div>').join("")};
bars("sev",sevs.map(s=>[s,S.by_severity[s]||0]),k=>col[k]);
bars("alg",Object.entries(S.by_algorithm).sort((a,b)=>b[1]-a[1]).slice(0,12),k=>/ML-|Hybrid|SLH|AES-256|LMS/.test(k)?"var(--info)":"var(--accent)");
let ep="";
if(R.tls&&R.tls.length){ep+='<table><thead><tr><th>TLS endpoint</th><th>Version</th><th>Negotiated</th><th>PQ groups</th><th>TLS 1.2</th><th>Chain</th></tr></thead><tbody>'+R.tls.map(t=>{const pq=Object.keys(t.pq_groups||{});return '<tr><td><code>'+esc(t.target)+'</code></td><td>'+esc(t.version||"unreachable")+'</td><td>'+esc(t.negotiated_group)+'</td><td>'+(pq.length?'<span class="q safe">'+esc(pq.join(", "))+'</span>':'<span class="q vulnerable">none</span>')+'</td><td>'+(t.accepts_tls12?"yes":"no")+'</td><td>'+esc((t.chain||[]).join(" → "))+'</td></tr>'}).join("")+'</tbody></table>'}
if(R.ssh&&R.ssh.length){ep+='<table style="margin-top:12px"><thead><tr><th>SSH endpoint</th><th>Banner</th><th>PQ key exchange</th><th>Host keys</th></tr></thead><tbody>'+R.ssh.map(t=>'<tr><td><code>'+esc(t.target)+'</code></td><td>'+esc(t.banner||t.error)+'</td><td>'+((t.pq_kex||[]).length?'<span class="q safe">'+esc(t.pq_kex.join(", "))+'</span>':'<span class="q vulnerable">none</span>')+'</td><td>'+esc((t.host_key_algorithms||[]).join(", "))+'</td></tr>').join("")+'</tbody></table>'}
if(ep)$("endpoints").innerHTML=ep;else $("endpoints-card").style.display="none";
const wave=f=>{if(f.quantum==="safe"||f.quantum==="hybrid")return 0;if(f.quantum==="weakened"||["low","info"].includes(f.severity))return 4;
 if(["key-exchange","protocol-config"].includes(f.usage))return 1;if(f.usage==="encryption")return (f.source==="tls"||f.source==="ssh")?1:2;
 if(["certificate","key-generation"].includes(f.usage))return ["high","critical"].includes(f.severity)?2:3;return 3};
$("waves").innerHTML=WAVES.map(w=>{const n=R.findings.filter(f=>wave(f)===w.N).length;return '<div class="wave"><h3>'+esc(w.Title)+' <span class="pill">'+n+'</span></h3><p>'+esc(w.Text)+'</p></div>'}).join("");
const loc=f=>f.line?f.target+":"+f.line:f.target;
function render(){const q=$("q").value.toLowerCase(),sv=$("fsev").value,sr=$("fsrc").value,nt=$("ftest").value==="no";
 const rows=R.findings.filter(f=>(!sv||f.severity===sv)&&(!sr||f.source===sr)&&(!nt||!f.in_test)&&(!q||(loc(f)+" "+f.algorithm+" "+f.rule_id+" "+f.message).toLowerCase().includes(q)));
 $("count").textContent=rows.length+" of "+R.findings.length+" findings";
 $("rows").innerHTML=rows.slice(0,2000).map(f=>'<tr><td><span class="sev '+f.severity+'">'+f.severity+'</span></td><td><code>'+esc(loc(f))+'</code>'+(f.in_test?' <span class="pill">test</span>':'')+'</td><td>'+esc(f.algorithm)+(f.key_size?' <span class="sub">'+f.key_size+'</span>':'')+'<br><span class="q '+f.quantum+'">'+f.quantum+'</span></td><td>'+esc(f.usage)+'</td><td>'+esc(f.message)+'<div class="sub">'+esc(f.rule_id)+'</div>'+(f.evidence?'<div class="ev">'+esc(f.evidence)+'</div>':'')+(f.remediation&&f.quantum!=="safe"&&f.quantum!=="hybrid"?'<div class="sub" style="margin-top:4px">→ '+esc(f.remediation)+'</div>':'')+'</td></tr>').join("")}
["q","fsev","fsrc","ftest"].forEach(id=>$(id).addEventListener("input",render));render();
</script></body></html>`))
