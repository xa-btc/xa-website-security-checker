"use strict";
const $ = (s) => document.querySelector(s);
const themeToggle = $("#theme-toggle");

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  themeToggle.setAttribute("aria-pressed", String(theme === "dark"));
}

applyTheme(localStorage.getItem("xa-theme") === "light" ? "light" : "dark");
themeToggle.addEventListener("click", () => {
  const theme = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  applyTheme(theme);
  localStorage.setItem("xa-theme", theme);
});
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let state = null, projectId = null, scanId = null, scan = null, view = "overview", busy = false, toastTimer, settingsDirty=false;
const names = {overview:"Overview",findings:"Findings",history:"Scan history",coverage:"Coverage & checks",checklist:"Manual review",settings:"Website settings"};
const quantity = (n,unit) => `${n} ${unit}${n===1?"":"s"}`;
const active = s => ["queued","running"].includes(s);
const date = s => new Date(s).toLocaleString(undefined,{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"});
const badge = v => `<span class="badge ${esc(v)}">${esc(v==="false_positive" ? "False positive" : v==="accepted" ? "Accepted risk" : v)}</span>`;
const needsReview = f => !["accepted","false_positive"].includes(f.status);
const selected = () => state?.projects.find(p => p.id === projectId);
function toast(message) { $("#toast").textContent=message; $("#toast").hidden=false; clearTimeout(toastTimer); toastTimer=setTimeout(()=>$("#toast").hidden=true,3500); }
async function api(path,body) {
  const response=await fetch(path,body === undefined ? {signal:AbortSignal.timeout(10000)} : {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body),signal:AbortSignal.timeout(10000)});
  const data=await response.json(); if(!response.ok) throw new Error(data.error || "Request failed"); return data;
}
function showView(next) {
  view=next; $("#view-crumb").textContent=names[view];
  document.querySelectorAll(".nav").forEach(b=>{
    b.classList.toggle("active",b.dataset.view===view);
    if(b.dataset.view===view) b.setAttribute("aria-current","page");
    else b.removeAttribute("aria-current");
  });
  document.querySelectorAll(".view").forEach(el=>el.hidden=el.id!==`${view}-view`);
  render();
}
let refreshId=0;
async function refresh(force=false) {
  if(busy && !force) return;
  busy=true;
  const request=++refreshId;
  try {
    const next=await api("/api/state");
    if(request!==refreshId) return;
    const preferred=!state && !next.memory_only ? localStorage.getItem("xa-project") : projectId;
    const site=next.projects.find(p=>p.id===preferred) || next.projects[0];
    const target=site?.scans.find(s=>s.id===scanId) || site?.scans[0];
    const snapshot=target ? await api(`/api/scans/${target.id}`) : null;
    // A newer selection takes priority over old responses still in flight.
    if(request!==refreshId) return;
    if(snapshot && (snapshot.id!==target.id || snapshot.project_id!==site.id)) {
      throw new Error("The scan does not match the selected website.");
    }
    state=next;
    projectId=site?.id || null;
    scanId=target?.id || null;
    scan=snapshot;
    $("#memory-notice").hidden=!state.memory_only;
    $("#connection-error").hidden=true;
    $(".engine-status").textContent="Local engine connected";
    if(force || !document.querySelector("dialog[open]") && !["finding-search","severity-filter","status-filter","change-filter"].includes(document.activeElement.id)) render();
  } catch(error) {
    if(request!==refreshId) return;
    $("#connection-error").textContent=`${error.message} Keep the local application running; refresh this page after a restart.`;
    $("#connection-error").hidden=false;
    $(".engine-status").textContent="Engine unavailable";
  } finally {
    if(request===refreshId) busy=false;
  }
}

function selectWebsite(id) {
  projectId=id;
  scanId=null;
  scan=null;
  checklistRequest++;
  checklistProject=null;
  checklist=null;
  settingsDirty=false;
  $("#settings-form").replaceChildren();
  $("#finding-detail").replaceChildren();
  $("#checklist-items").replaceChildren();
  $("#finding-search").value="";
  for(const name of ["severity","change","status"]) $("#"+name+"-filter").value="";
  rememberProject();
  render();
  return refresh(true);
}
function coverageWarnings(result) {
  if(!result || active(result.status) || result.unreadable) return [];
  const warnings=[];
  if(!result.pages.length) warnings.push("No pages were observed.");
  else if(result.status!=="completed") warnings.push("This scan did not finish all checks.");
  if(result.errors.length) warnings.push(`${result.errors.length} ${result.errors.length===1?"error":"errors"} recorded.`);
  const truncated=result.pages.filter(page=>page.truncated).length;
  if(truncated) warnings.push(`${truncated} ${truncated===1?"page was":"pages were"} truncated.`);
  if(result.queued_unvisited) warnings.push(`${result.queued_unvisited} queued ${result.queued_unvisited===1?"URL was":"URLs were"} left unvisited.`);
  if(result.options?.verify_tls===false) warnings.push("Certificate verification was disabled.");
  return warnings;
}
// Leave unchanged lists mounted during polling so keyboard and screen-reader
// users keep their position. Restore the same action if the list itself changes.
function updateMarkup(element,markup) {
  if(element.innerHTML===markup) return;
  const focus=element.contains(document.activeElement) ? document.activeElement : null;
  const key=focus?.dataset.finding ? "finding" : focus?.dataset.scan ? "scan" : null;
  element.innerHTML=markup;
  if(key) {
    const action=[...element.querySelectorAll("button")].find(button=>button.dataset[key]===focus.dataset[key]);
    action?.focus({preventScroll:true});
  }
}
function render() {
  if(!state) return;
  const p=selected(), r=scan?.result, findings=r?.findings || [];
  $("#version").textContent=`VERSION ${state.version} · LOCAL ENGINE`;
  updateMarkup($("#website-select"), state.projects.length ? state.projects.map(p=>`<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("") : '<option value="">No websites yet</option>');
  $("#website-select").value=projectId || "";
  $("#empty-state").hidden=!!p; $("#project-workspace").hidden=!p;
  $("#page-title").textContent=p ? (view==="overview" ? p.name : names[view]) : "Know where your website stands.";
  $("#page-subtitle").textContent=p ? p.url : "Find issues, understand the evidence, and keep track of what changes.";
  $("#new-scan").textContent=p ? "＋ New scan" : "＋ Add website";
  $("#nav-count").textContent=findings.filter(needsReview).length;
  if(!p) return;
  if(view==="checklist" && checklistProject!==p.id) loadChecklist(p.id);
  const running=p.scans.find(s=>active(s.status));
  $("#new-scan").disabled=!!running;
  const strip=$("#scan-strip"); strip.classList.toggle("live",active(r?.status));
  strip.innerHTML=r ? `${active(r.status)?'<span class="pulse"></span>':badge(r.status)}<strong>${active(r.status)?esc(r.phase):"Selected scan"}</strong><span>${date(scan.created_at)}</span><div class="scan-meta"><span>${quantity(r.requests,"request")} · ${r.duration_seconds || 0}s</span>${active(r.status)?`<button class="secondary" data-cancel="${esc(scan.id)}">Cancel scan</button>`:`<button class="text-button export" data-format="html">Export report</button>`}</div>` : '<strong>Ready when you are.</strong><span>Run your first scan to see findings here.</span>';
  strip.hidden=view==="checklist";
  const warnings=coverageWarnings(r);
  $("#coverage-notice").hidden=!warnings.length || !["overview","findings"].includes(view);
  $("#coverage-message").textContent=warnings.join(" ");
  if(r?.unreadable) {
    strip.innerHTML=`${badge("failed")}<strong>Saved scan unreadable</strong><span>Original record preserved. Counts are unavailable.</span>`;
  }
  if(running && running.id!==scanId) strip.innerHTML+=`<button class="text-button" data-scan="${esc(running.id)}">View active scan</button>`;
  const open=findings.filter(needsReview);
  const groups=groupFindings(open);
  $("#metric-open").textContent=r ? groups.length : "—";
  $("#metric-occurrences").textContent=r ? `${quantity(open.length,"occurrence")} across ${quantity(new Set(open.map(f=>f.url)).size,"location")}` : "Across the selected scan";
  $("#metric-high").textContent=r ? open.filter(f=>["high","critical"].includes(f.severity)).length : "—";
  $("#metric-pages").textContent=r ? r.pages.length : "—";
  $("#metric-requests").textContent=r ? `${quantity(r.requests,"request")} made` : "No requests yet";
  $("#metric-new").textContent=r?.comparison?.new ?? "—";
  $("#metric-baseline").textContent=r?.comparison?.baseline_id ? (r.comparison.not_seen==null ? "Awaiting complete coverage" : `${quantity(r.comparison.not_seen,"previous finding")} not seen`) : "Run a second matching scan";
  updateMarkup($("#priority-list"), open.length ? groups.slice(0,5).map(group=>{const f=group[0];return `<button class="priority-item" data-finding="${esc(f.id)}">${badge(f.severity)}<span class="priority-text"><strong>${esc(f.title)}</strong><small>${quantity(group.length,"occurrence")} · ${quantity(new Set(group.map(f=>f.url)).size,"location")}</small></span></button>`;}).join("") : `<div class="blank">${!r ? "Your findings will appear after your first scan." : active(r.status) ? "Scanning… findings will appear as pages are checked." : !r.pages.length ? "No pages were checked. Open Coverage & checks to review errors." : warnings.length ? "No open findings in the available evidence. Review coverage before drawing conclusions." : "No open findings in this scan.<br>Review coverage before drawing conclusions."}</div>`);
  updateMarkup($("#severity-bars"), ["critical","high","medium","low","info"].filter(s=>s!=="critical" || findings.some(f=>f.severity===s)).map(s=>{const n=findings.filter(f=>f.severity===s).length;return `<div class="severity-row"><span>${s[0].toUpperCase()+s.slice(1)}</span><progress class="severity-progress ${s}" value="${n}" max="${Math.max(findings.length,1)}" aria-label="${s} findings"></progress><strong>${n}</strong></div>`;}).join(""));
  if(r?.unreadable) {
    for(const id of ["metric-open","metric-high","metric-pages","metric-requests","metric-new","metric-occurrences","metric-baseline","nav-count"]) $("#"+id).textContent="—";
    $("#priority-list").textContent="Open Coverage & checks for the local history error.";
    $("#severity-bars").textContent="Unavailable";
  }
  if(view==="findings") renderFindings();
  if(view==="history") renderHistory();
  if(view==="coverage") renderCoverage();
  if(view==="settings" && !settingsDirty && !$("#settings-form").contains(document.activeElement)) renderSettings();
}
let checklistProject=null, checklist=null, checklistRequest=0;
async function loadChecklist(id) {
  const request=++checklistRequest;
  checklistProject=id;
  checklist=null;
  const items=$("#checklist-items"), counts=$("#checklist-counts");
  items.replaceChildren();
  counts.textContent="Loading manual reviews…";
  try {
    const data=await api(`/api/projects/${id}/checklist`);
    if(request!==checklistRequest || id!==projectId) return;
    checklist=data;
    counts.innerHTML=Object.entries(data.statuses).map(([key,label])=>
      `<span class="badge ${esc(key)}">${data.controls.filter(c=>c.status===key).length} ${esc(label)}</span>`).join("");
    for(const area of new Set(data.controls.map(c=>c.area))) {
      const rows=data.controls.filter(c=>c.area===area).map(c=>`
        <button type="button" class="control-row" data-control="${esc(c.id)}">
          <span><strong>${esc(c.title)}</strong><small>${esc(c.question)}</small></span>
          <span class="control-state"><span class="badge ${esc(c.status)}">${esc(data.statuses[c.status])}</span>
            ${c.updated_at?`<small>${esc(new Date(c.updated_at).toLocaleDateString())}</small>`:""}
          </span>
        </button>`).join("");
      items.insertAdjacentHTML("beforeend",`<section><h3>${esc(area)}</h3>${rows}</section>`);
    }
  } catch(error) {
    if(request===checklistRequest) counts.textContent=error.message+" Refresh the checklist to retry.";
  }
}
function editControl(key) {
  if(!checklist || checklistProject!==projectId) return;
  const control=checklist.controls.find(c=>c.id===key);
  if(!control) return;
  const form=$("#control-form");
  form.dataset.project=projectId;
  form.dataset.control=key;
  form.dataset.revision=control.revision;
  form.querySelector(".form-error").textContent="";
  $("#control-area").textContent="Manual review · "+control.area;
  $("#control-title").textContent=control.title;
  $("#control-question").textContent=control.question;
  $("#control-evidence").textContent=control.evidence;
  form.elements.status.replaceChildren(...Object.entries(checklist.statuses).map(([value,label])=>new Option(label,value)));
  form.elements.status.value=control.status;
  form.elements.note.value=control.note;
  $("#control-dialog").showModal();
}

function groupFindings(findings) { const groups=new Map(); for(const f of findings) { if(!groups.has(f.rule)) groups.set(f.rule,[]); groups.get(f.rule).push(f); } return [...groups.values()]; }
function renderFindings() {
  document.querySelectorAll(".export").forEach(b=>b.disabled=!scan || !!scan.result.unreadable);
  const q=$("#finding-search").value.toLowerCase(), severity=$("#severity-filter").value, status=$("#status-filter").value, change=$("#change-filter").value;
  const findings=(scan?.result.findings || []).filter(f=>(!severity || f.severity===severity)&&(!status || f.status===status)&&(!change || f.change===change)&&(!q || [f.title,f.url,f.evidence,f.category].join(" ").toLowerCase().includes(q)));
  if($("#group-findings").checked) {
    updateMarkup($("#finding-table"), findings.length ? `<table><thead><tr><th>Severity</th><th>Issue type</th><th>Occurrences</th><th>Locations</th><th>Open / reviewing</th></tr></thead><tbody>${groupFindings(findings).map(group=>{const f=group[0];return `<tr><td>${badge(f.severity)}</td><td><button class="finding-title" data-finding="${esc((group.find(needsReview) || f).id)}">${esc(f.title)}</button><small>${esc(f.category)}</small></td><td data-label="Occurrences">${group.length}</td><td data-label="Locations">${new Set(group.map(f=>f.url)).size}</td><td data-label="Open / reviewing">${group.filter(needsReview).length}</td></tr>`;}).join("")}</tbody></table>` : '<div class="blank">No findings match this view.</div>');
    return;
  }
  updateMarkup($("#finding-table"), findings.length ? `<table><thead><tr><th>Severity</th><th>Finding / affected page</th><th>Confidence</th><th>Status</th><th>Change</th></tr></thead><tbody>${findings.map(f=>`<tr><td>${badge(f.severity)}</td><td><button class="finding-title" data-finding="${esc(f.id)}">${esc(f.title)}</button><small>${esc(f.url)}</small></td><td data-label="Confidence">${esc(f.confidence)}</td><td data-label="Status">${badge(f.status)}</td><td data-label="Change">${f.change==="first scan"?"No baseline":esc(f.change)}</td></tr>`).join("")}</tbody></table>` : '<div class="blank">No findings match this view.</div>');
}
function renderHistory() {
  const rows=selected()?.scans || [];
  const comparison=scan?.result.comparison;
  const counts=comparison?.coverage;
  const baseline=rows.find(row=>row.id===comparison?.baseline_id);
  updateMarkup($("#baseline-summary"),comparison ? `
    <div class="comparison-box">
      <h3>Selected scan · ${esc(date(scan.created_at))}</h3>
      ${baseline ? `<p>Compared with <button class="text-button" data-scan="${esc(baseline.id)}">${esc(date(baseline.created_at))}</button> · ${quantity(comparison.new,"new occurrence")}</p>` : ""}
      ${counts ? `<p><strong>${quantity(comparison.not_seen,"previous occurrence")} not seen</strong></p>
        <ul class="coverage-list">
          <li>${counts.same_check} with the same check repeated on a comparable page</li>
          <li>${counts.page_missing} on pages absent from this scan</li>
          <li>${counts.uncertain} without comparable page evidence</li>
        </ul>` : ""}
      <p class="hint">${esc(comparison.note)}</p>
    </div>` : "");
  updateMarkup($("#history-table"), rows.length ? `<table><thead><tr><th>Started</th><th>Status</th><th>Findings</th><th>Pages</th><th>Duration</th><th></th></tr></thead><tbody>${rows.map(s=>`<tr><td>${date(s.created_at)}${s.id===scanId?'<small>Selected scan</small>':""}</td><td>${badge(s.status)}${s.unreadable?"<small>Unreadable</small>":""}</td><td>${s.unreadable?"—":esc(s.findings)}</td><td>${s.unreadable?"—":esc(s.pages)}</td><td>${s.unreadable?"—":esc(s.duration_seconds)+"s"}</td><td><button class="secondary" data-scan="${esc(s.id)}" aria-label="Open scan from ${esc(date(s.created_at))}">Open scan</button></td></tr>`).join("")}</tbody></table>` : '<div class="blank">No scans yet.</div>');
}
// Polling should not close disclosures, lose keyboard focus or reset table scroll.
let renderedCoverageId = null;
function renderCoverage() {
  const r=scan?.result;
  if(scan && renderedCoverageId===scan.id) return;
  const expanded = new Set();
  const panel = $("#coverage-view");
  if(scan && panel.dataset.scan===scan.id) {
    panel.querySelectorAll("details[open]").forEach(item=>expanded.add(item.dataset.key));
  }
  panel.dataset.scan=scan?.id || "";
  const warnings=coverageWarnings(r);
  const authentication=r?.auth_used==null?"Authentication unrecorded":r.auth_used?"Authentication supplied":"Unauthenticated";
  $("#coverage-content").innerHTML=r ? `
    ${r.unreadable?"":`<div class="coverage-summary">
      <span>${quantity(r.pages.length,"page")} observed</span>
      <span>${quantity(r.checked_rules.length,"rule")} evaluated</span>
      <span>${quantity(r.requests,"request")}</span>
      <span>${quantity(r.errors.length,"error")}</span>
      <span>${authentication}</span>
    </div>`}
    ${warnings.length?`<div class="error-list">${esc(warnings.join(" "))}</div>`:""}
    ${r.errors.length?"<h3>Errors and incomplete checks</h3>":""}
    ${r.errors.map(x=>`<div class="error-list"><strong>${esc(x.url)}</strong><br>${esc(x.message)}</div>`).join("")}
    <p class="hint">${esc(r.comparison?.note || "")}</p>
    ${r.limitations.length?`<details data-key="limitations">
      <summary>Scan scope and limitations</summary>
      <ul class="coverage-list">${r.limitations.map(x=>`<li>${esc(x)}</li>`).join("")}</ul>
    </details>`:""}
    ${r.skipped.length?`<details data-key="skipped">
      <summary>Skipped URLs (${quantity(r.skipped.length,"retained example")})</summary>
      ${r.skipped.map(x=>`<p class="hint">${esc(x.url)}<br>${esc(x.reason)}</p>`).join("")}
    </details>`:""}` : '<p class="blank">Run a scan to see its exact coverage.</p>';
  $("#pages-table").innerHTML=r?.pages.length ? `<table><thead><tr><th>HTTP</th><th>URL / title</th><th>Time</th><th>TLS</th></tr></thead><tbody>${r.pages.map(p=>`<tr><td>${esc(p.status)}</td><td class="url-cell">${esc(p.url)}<small>${esc(p.title)}${p.truncated?" · BODY TRUNCATED":""}</small></td><td>${esc(p.elapsed_ms)}ms</td><td>${esc(p.tls.protocol || "HTTP")}${p.tls.protocol?`<small>${esc(p.tls.cipher || "")} · ${esc(p.tls.key_exchange || "Key exchange unrecorded")}</small>`:""}${p.tls.protocol ? `<small>Certificate ${p.tls.verified ? "verified" : "unverified"} · ${esc(p.tls.certificate_public_key || p.tls.certificate_inventory_status || "Key unrecorded")}</small>` : ""}</td></tr>`).join("")}</tbody></table>` : '<div class="blank">No pages recorded.</div>';
  renderSurface(r);
  panel.querySelectorAll("details").forEach(item=>item.open=expanded.has(item.dataset.key));
  renderedCoverageId=scan && !active(scan.status) ? scan.id : null;
  $("#rule-table").innerHTML=`<table><thead><tr><th>Check</th><th>Category</th><th>Severity</th><th>Coverage</th></tr></thead><tbody>${state.rules.map(rule=>`<tr><td>${esc(rule.title)}<small>${esc(rule.id)}</small></td><td>${esc(rule.category)}</td><td>${badge(rule.severity)}</td><td>${r?.checked_rules.includes(rule.id)?"Evaluated":"Not evaluated"}</td></tr>`).join("")}</tbody></table>`;
}
function renderSurface(r) {
  if(!r) { $("#surface-content").innerHTML=""; return; }
  const network=r.network, tls=r.tls_checks;
  const table=(headers,rows)=>`<div class="table-wrap"><table><thead><tr>${headers.map(h=>`<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map(row=>`<tr>${row.map(value=>`<td class="url-cell">${esc(value)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  let content="";
  if(r.certificates?.length) {
    const baseline=r.comparison?.baseline_created_at;
    content+='<section class="certificates"><h3>Leaf certificates</h3>';
    content+=`<p class="hint">Trust was checked at scan time where verification was enabled. ${baseline ? `Compared with ${esc(date(baseline))}. A newly observed fingerprint may reflect renewal or another CDN node.` : "No matching completed baseline."} Comparisons require verified samples at the same host and port.</p>`;
    content+=r.certificates.map((leaf,index)=>`
      <details class="certificate" data-key="leaf-${index}">
        <summary><strong>${esc(leaf.endpoint)}</strong> · ${leaf.verified?"Verified":"Unverified"} · ${esc(leaf.comparison)}
          <span>${leaf.expires==="Unrecorded"?"Expiry unrecorded":"Expires "+esc(leaf.expires)} · ${leaf.pages} ${leaf.pages===1?"page":"pages"}</span>
        </summary>
        <dl>
          <dt>Issuer</dt><dd>${esc(leaf.issuer)}</dd>
          <dt>Leaf SHA-256</dt><dd><code>${esc(leaf.fingerprint || "Unrecorded")}</code></dd>
          <dt>Public key</dt><dd>${esc(leaf.public_key)}</dd>
          <dt>Signature OID</dt><dd>${esc(leaf.signature_oid)}</dd>
        </dl>
      </details>`).join("");
    content+="</section>";
  }
  if(r.skip_counts && Object.keys(r.skip_counts).length) {
    const reasons=Object.entries(r.skip_counts).sort((a,b)=>b[1]-a[1]);
    content+='<h3>Recorded skip decisions</h3><p class="hint">A repeated link can count more than once. Up to 100 examples are retained above.</p>';
    content+=table(["Reason","Count"],reasons);
  }
  if(active(r.status) && r.queued_unvisited) content+=`<p class="hint">${esc(quantity(r.queued_unvisited,"distinct URL"))} still queued.</p>`;
  content+='<h3>Surface inventory</h3><p class="hint">Observed hosts are leads, not proof of ownership. Only your selected target is scanned.</p>';
  content+=table(["Host","Observed in","Scope"],(r.assets||[]).map(a=>[a.host,a.source,a.scope]));
  content+='<h3>Selected-host TCP checks</h3>';
  content+=network?`<p class="hint">${esc(network.note)}</p>`+table(["Address","Port","State","Service hint"],network.observations.map(n=>[n.address,n.port,n.state,n.service_hint])):'<p class="hint">Not evaluated for this scan.</p>';
  if(r.comparison?.new_open_ports?.length) content+=`<p class="hint">Newly observed open ports: ${esc(r.comparison.new_open_ports.join(", "))}</p>`;
  content+='<h3>TLS capabilities</h3>';
  content+=tls?`<p class="hint">${esc(tls.note)}</p>`+table(["Version","Result","Negotiated / reason"],tls.observations.map(t=>[t.protocol,t.state,t.negotiated||t.reason||""])):'<p class="hint">Not evaluated for this scan.</p>';
  content+='<details data-key="probes"><summary>Exposure probe outcomes</summary>'+table(["URL","HTTP","Result"],(r.probes||[]).map(p=>[p.url,p.http_status||"—",p.outcome]))+'</details>';
  content+='<details data-key="discovery"><summary>Discovery documents</summary>'+table(["URL","Type","HTTP","Entries"],(r.discovery||[]).map(d=>[d.url,d.type,d.status,d.discovered||0]))+'</details>';
  $("#surface-content").innerHTML=content;
}
function settingsFields(p) {
  const o={...state.defaults,...p.options};
  return `<div class="actions"><button type="button" class="secondary" data-preset="baseline">Baseline website checks</button><button type="button" class="secondary" data-preset="enhanced">Enhanced website checks</button></div><p class="hint">Enhanced selects 200 pages, sitemap discovery and exposure checks. Save settings to apply the preset. Network and TLS probes remain separate.</p><div class="field-grid"><label>Website name<input name="name" required maxlength="100" value="${esc(p.name)}"></label><label>Target URL<input name="url" readonly value="${esc(p.url)}"></label><label>Maximum pages<input name="max_pages" type="number" min="1" max="200" value="${o.max_pages}" required></label><label>Maximum crawl depth<input name="max_depth" type="number" min="0" max="8" value="${o.max_depth}" required></label><label>Requests per second<input name="rate" type="number" min="1" max="5" value="${o.rate}" required></label><label>Path scope<input name="path_scope" value="${esc(o.path_scope)}" required></label></div><label>Excluded path fragments (one per line)<textarea name="exclude_paths" rows="6">${esc(o.exclude_paths)}</textarea></label><p class="hint">Matches anywhere in the decoded URL path. Add application-specific routes that change data. Path scope includes the selected path and its descendants.</p>${[["allow_private","Allow localhost and private network targets"],["verify_tls","Verify HTTPS certificates"],["exposure_checks","Check common exposed files and CORS (15 content probes plus control and CORS requests)"],["include_queries","Crawl links with query strings (values are redacted in reports)"],["discovery_checks","Discover pages through robots.txt and up to five sitemaps"],["network_checks","Check selected TCP ports on infrastructure I am authorized to test"],["tls_checks","Check TLS 1.0 / 1.1 / 1.2 / 1.3 capabilities without credentials"]].map(([key,label])=>`<label class="checkbox"><input type="checkbox" name="${key}" ${o[key]?"checked":""}>${label}</label>`).join("")}<label>TCP ports (up to 32, comma-separated)<input name="network_ports" value="${esc(o.network_ports)}" maxlength="250" required></label><p class="hint">TCP checks use up to four resolved IPs of the selected hostname. Shared hosting/CDN IPs may belong to another operator; enable only when you may test that infrastructure. Other discovered hostnames are listed without scanning.</p><p class="hint">Exposure checks validate environment, Git, API, diagnostic, package and backup content within your path scope and compare against a nonexistent-page control. Disabling certificate verification is for local self-signed development sites; authentication is unavailable in that mode.</p><p class="form-error" role="alert"></p><button class="primary" type="submit">Save settings</button>`;
}
function renderSettings() { const p=selected(); if(p) $("#settings-form").innerHTML=settingsFields(p); }
function openFinding(id) {
  const f=scan?.result.findings.find(f=>f.id===id); if(!f) return;
  const guide=scan.result.review_guides?.[f.rule];
  const followUp=guide ? `<details class="manual-review"><summary>How to verify the fix</summary><p>${esc(guide.context)}</p><p>${esc(guide.verify)}</p></details>` : "";
  $("#finding-detail").innerHTML=`<div class="detail-badges">${badge(f.severity)}${badge(f.status)}<span class="badge info">${esc(f.confidence)} confidence</span></div><h2>${esc(f.title)}</h2><div class="detail-url">${esc(f.url)}</div><h3>Observed evidence</h3><pre>${esc(f.evidence)}</pre><h3>Recommended fix</h3><p>${esc(f.remediation)}</p>${followUp}<p class="hint">${esc(f.rule)}${f.cwe?` · ${esc(f.cwe)}`:""} · ${f.change==="first scan"?"No baseline":esc(f.change)}</p><form id="triage-form" data-id="${esc(f.id)}"><label>Review status<select name="status"><option value="open">Open</option><option value="reviewing">Reviewing</option><option value="accepted">Accepted risk</option><option value="false_positive">False positive</option></select></label><label>Your note<textarea name="note" rows="3" maxlength="2000" placeholder="Add context or a planned fix…">${esc(f.note)}</textarea></label><p class="hint">Choose Accepted risk for a real issue you are keeping, or False positive if the evidence does not support the finding. Both stay in reports and leave the open list. Reviews follow this occurrence across scans of this website.</p><p class="form-error" role="alert"></p><div class="dialog-actions"><button type="button" class="secondary close-dialog">Close</button><button class="primary" type="submit">Save review</button></div></form>`;
  const related=(scan?.result.findings || []).filter(item=>item.rule===f.rule);
  if(related.length>1) $("#finding-detail").insertAdjacentHTML("beforeend",`<details><summary>All ${related.length} occurrences of this issue</summary>${related.map(item=>`<p><button class="text-button" data-related="${esc(item.id)}">${esc(item.url)}</button> ${badge(item.status)}</p>`).join("")}</details>`);
  $("#triage-form select").value=f.status; $("#finding-dialog").showModal();
}
function rememberProject() {
  if(!state?.memory_only) localStorage.setItem("xa-project",projectId);
}
function openAdd() { $("#website-form").reset(); $("#website-form .form-error").textContent=""; $("#website-dialog").showModal(); }
function openScan() {
  const p=selected(); if(!p) return openAdd();
  $("#scan-form").reset(); $("#scan-form .form-error").textContent="";
  $("#scan-target").textContent=p.url;
  const form=$("#scan-form");
  form.dataset.project=p.id;
  const secure=new URL(p.url).protocol==="https:" && p.options.verify_tls;
  $("#scan-auth").open=false;
  $("#scan-auth").hidden=!secure;
  form.elements.authorization.disabled=!secure;
  form.elements.cookie.disabled=!secure;
  $("#auth-unavailable").hidden=secure;
  $("#auth-unavailable").textContent=secure ? "" : "Authentication is unavailable. Use an HTTPS website with certificate verification enabled.";
  $("#scan-config").textContent=`Up to ${quantity(p.options.max_pages,"page")} · depth ${p.options.max_depth} · ${p.options.rate} requests/second · ${p.options.exposure_checks?"exposure checks enabled":"baseline checks"} · ${p.options.discovery_checks?"sitemaps on":"sitemaps off"} · ${p.options.network_checks?"TCP ports: "+p.options.network_ports:"TCP checks off"} · ${p.options.tls_checks?"TLS probes on":"TLS probes off"}`;
  const scope=p.options.path_scope || "/";
  const restrictions=p.options.exclude_paths.split(/\r?\n/).filter(line=>line.trim()).length;
  $("#scan-config").textContent+=` · Path ${scope} · ${quantity(restrictions,"exclusion")} · Query crawling ${p.options.include_queries?"on":"off"}`;
  if(!p.options.verify_tls) $("#scan-config").textContent+=" · Certificate verification disabled";
  $("#scan-dialog").showModal();
}
document.addEventListener("click", async event=>{
  const b=event.target.closest("button"); if(!b) return;
  if(b.classList.contains("close-dialog")) { b.closest("dialog").close(); return; }
  if(b.dataset.view) {
    if(b.dataset.view==="checklist") checklistProject=null;
    return showView(b.dataset.view);
  }
  if(b.id==="reload-checklist") return loadChecklist(projectId);
  if(b.dataset.control) return editControl(b.dataset.control);
  if(b.dataset.related) { $("#finding-dialog").close(); return openFinding(b.dataset.related); }
  if(b.dataset.finding) return openFinding(b.dataset.finding);
  if(b.classList.contains("export")) {
    if(!scan) return;
    const link=document.createElement("a");
    link.href=`/api/scans/${scan.id}/${b.dataset.format}`;
    link.download="";
    link.click();
    return;
  }
  if(b.id==="add-site" || b.id==="empty-add") return openAdd();
  if(b.id==="new-scan") return openScan();
  if(b.id==="all-findings") return showView("findings");
  if(b.id==="view-coverage") return showView("coverage");
  try {
    if(b.dataset.preset) {
      const form=$("#settings-form"), enhanced=b.dataset.preset==="enhanced";
      form.elements.max_pages.value=enhanced?200:30;
      form.elements.max_depth.value=enhanced?5:3;
      form.elements.discovery_checks.checked=enhanced;
      form.elements.exposure_checks.checked=enhanced;
      settingsDirty=true; toast("Preset selected. Save settings to apply it.");
    }
    if(b.dataset.scan) { scanId=b.dataset.scan; await refresh(true); showView("overview"); }
    if(b.dataset.cancel) { await api(`/api/scans/${b.dataset.cancel}/cancel`,{}); toast("Cancellation requested. The current request may take a few seconds to finish."); }
    if(b.id==="demo-scan") { b.disabled=true; const demo=await api("/api/demo",{}); projectId=demo.project_id; scanId=demo.scan_id; rememberProject(); await refresh(true); toast("Scanning the local demonstration website."); }
  } catch(error) { toast(error.message); } finally { if(b.id==="demo-scan") b.disabled=false; }
});
document.addEventListener("submit", async event=>{
  event.preventDefault(); const form=event.target, submit=form.querySelector('[type="submit"]'), error=form.querySelector(".form-error");
  if(error) error.textContent=""; if(submit) submit.disabled=true;
  try {
    const values=Object.fromEntries(new FormData(form));
    if(form.id==="website-form") {
      const p=await api("/api/projects",{name:values.name,url:values.url,options:{allow_private:form.elements.allow_private.checked}});
      $("#website-dialog").close(); await selectWebsite(p.id);
      if(projectId===p.id && selected()) { showView("overview"); openScan(); }
    } else if(form.id==="scan-form") {
      const id=form.dataset.project;
      if(id!==projectId) throw new Error("Website selection changed. Reopen the scan dialog.");
      const started=await api(`/api/projects/${id}/scan`,{auth:{Authorization:values.authorization,Cookie:values.cookie}});
      if(id!==projectId) return;
      form.reset(); $("#scan-dialog").close(); scanId=started.id; await refresh(true); showView("overview");
    } else if(form.id==="settings-form") {
      const options={}; for(const key of Object.keys(state.defaults)) options[key]=typeof state.defaults[key]==="boolean" ? form.elements[key].checked : typeof state.defaults[key]==="number" ? Number(values[key]) : values[key];
      await api(`/api/projects/${projectId}`,{name:values.name,url:values.url,options}); settingsDirty=false; toast("Settings saved for your next scan."); await refresh(true);
    } else if(form.id==="control-form") {
      const id=form.dataset.project;
      if(id!==projectId) throw new Error("The selected website changed. Reopen the checklist.");
      await api(`/api/projects/${id}/checklist/${form.dataset.control}`,{...values,revision:Number(form.dataset.revision)});
      $("#control-dialog").close();
      if(id===projectId) await loadChecklist(id);
      toast("Manual review saved.");
    } else if(form.id==="triage-form") {
      await api(`/api/scans/${scanId}/findings/${form.dataset.id}`,values); $("#finding-dialog").close(); await refresh(true); toast("Finding review saved.");
    }
  } catch(e) { if(error) error.textContent=e.message; else toast(e.message); } finally { if(submit) submit.disabled=false; }
});
$("#website-select").addEventListener("change",event=>selectWebsite(event.target.value));
$("#settings-form").addEventListener("input",()=>settingsDirty=true);
$("#finding-search").addEventListener("input",renderFindings);
$("#group-findings").addEventListener("change",renderFindings);
$("#severity-filter").addEventListener("change",renderFindings);
$("#status-filter").addEventListener("change",renderFindings);
$("#change-filter").addEventListener("change",renderFindings);
$("#control-dialog").addEventListener("close",()=>{
  const form=$("#control-form");
  form.reset();
  delete form.dataset.control;
  delete form.dataset.project;
  delete form.dataset.revision;
});
$("#scan-dialog").addEventListener("close",()=>{
  $("#scan-form").reset();
  $("#scan-auth").open=false;
  delete $("#scan-form").dataset.project;
});
refresh(true);
setInterval(()=>refresh(),1800);
