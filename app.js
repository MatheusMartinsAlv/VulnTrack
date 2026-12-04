const STORAGE_KEY = 'vulntrack-v2';
let data = JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null') || { systems: [], cves: [] };
let latestResults = [];
const $ = (selector) => document.querySelector(selector);
const esc = (value) => String(value).replace(/[&<>'"]/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[char]));
const persist = () => localStorage.setItem(STORAGE_KEY, JSON.stringify(data));

function severity(score) { if (score == null) return 'unknown'; if (score >= 9) return 'critical'; if (score >= 7) return 'high'; if (score >= 4) return 'medium'; return 'low'; }
function severityLabel(value) { return ({critical:'Crítica',high:'Alta',medium:'Média',low:'Baixa',unknown:'Sem CVSS'})[value] || 'Não avaliada'; }
function getSystem(id) { return data.systems.find(system => system.id === id); }
function statusLabel(status) { return ({open:'Aberta',in_progress:'Em correção',fixed:'Corrigida'})[status] || 'Aberta'; }
function dateLabel(value) { return value ? new Intl.DateTimeFormat('pt-BR',{dateStyle:'short',timeStyle:'short'}).format(new Date(value)) : '—'; }
function isVersionConfirmed(cve) { return Boolean(cve.cpeName); }
function renderMetrics() {
  const confirmed = data.cves.filter(isVersionConfirmed);
  const open = confirmed.filter(cve => cve.status !== 'fixed');
  const critical = open.filter(cve => cve.severity === 'critical').length;
  const monitoredCount = data.systems.filter(system => system.scanState === 'complete' || confirmed.some(cve => cve.systemId === system.id)).length;
  const fixed = confirmed.filter(cve => cve.status === 'fixed' && cve.createdAt && cve.resolvedAt);
  const mttr = fixed.length ? fixed.reduce((sum,cve)=>sum+(cve.resolvedAt-cve.createdAt)/86400000,0)/fixed.length : null;
  const criticalFixed = confirmed.filter(cve => cve.severity === 'critical' && cve.status === 'fixed' && cve.createdAt && cve.resolvedAt);
  const sla = criticalFixed.length ? Math.round(criticalFixed.filter(cve=>cve.resolvedAt-cve.createdAt<=7*86400000).length/criticalFixed.length*100) : null;
  const high = open.filter(cve => cve.severity === 'high').length;
  $('#metrics').innerHTML = `
    <article class="metric critical"><div class="label">CRÍTICAS EM ABERTO</div><div class="value">${critical}</div><div class="sub">prioridade máxima</div></article>
    <article class="metric blue"><div class="label">MTTR</div><div class="value">${mttr === null ? '—' : `${mttr.toFixed(1)}d`}</div><div class="sub">média até a correção</div></article>
    <article class="metric"><div class="label">SISTEMAS MONITORADOS</div><div class="value">${data.systems.length ? Math.round(monitoredCount/data.systems.length*100) : 0}%</div><div class="sub">${monitoredCount} de ${data.systems.length} consultados na NVD</div></article>
    <article class="metric"><div class="label">SLA CRÍTICO (7 DIAS)</div><div class="value">${sla === null ? '—' : `${sla}%`}</div><div class="sub">${high} vulnerabilidades altas em aberto</div></article>`;
}
function refreshSystemSelects() {
  const options = data.systems.map(system => `<option value="${esc(system.id)}">${esc(system.name)} · ${esc(system.software)}</option>`).join('');
  $('#nvd-system').innerHTML = options || '<option value="">Cadastre um sistema primeiro</option>';
  const current = $('#system-filter').value;
  $('#system-filter').innerHTML = '<option value="all">Todos os sistemas</option>' + data.systems.map(system => `<option value="${esc(system.id)}">${esc(system.name)}</option>`).join('');
  $('#system-filter').value = [...$('#system-filter').options].some(option => option.value === current) ? current : 'all';
  const selected = getSystem($('#nvd-system').value);
  if (selected) { $('#nvd-query').value = selected.software; $('#nvd-version').value = selected.version; }
  else { $('#nvd-query').value = ''; $('#nvd-version').value = ''; }
}
function renderCves() {
  const severityFilter = $('#severity-filter').value, systemFilter = $('#system-filter').value;
  const cves = data.cves.filter(cve => (severityFilter === 'all' || cve.severity === severityFilter) && (systemFilter === 'all' || cve.systemId === systemFilter)).sort((a,b)=>(b.score||0)-(a.score||0));
  $('#cve-table').innerHTML = cves.map(cve => { const system = getSystem(cve.systemId); return `<tr><td>${esc(cve.id)}</td><td><strong>${esc(system?.name || 'Sistema removido')}</strong><br><span class="source">${esc(system?.software || '')} ${esc(system?.version || '')}</span></td><td class="score">${cve.score == null ? '—' : cve.score.toFixed(1)}</td><td><span class="badge ${cve.severity}">${severityLabel(cve.severity)}</span></td><td><select class="status-select" data-cve-id="${esc(cve.id)}" data-system-id="${esc(cve.systemId)}" aria-label="Status de ${esc(cve.id)}"><option value="open" ${(!cve.status||cve.status==='open')?'selected':''}>Aberta</option><option value="in_progress" ${cve.status==='in_progress'?'selected':''}>Em correção</option><option value="fixed" ${cve.status==='fixed'?'selected':''}>Corrigida</option></select></td><td class="source">${isVersionConfirmed(cve)?'NVD · CPE confirmada':'Busca antiga · versão não validada'}</td></tr>`; }).join('');
  $('#empty-cves').classList.toggle('hidden', cves.length !== 0);
}
function renderSystems() {
  $('#systems-grid').innerHTML = data.systems.map(system => {
    const count = data.cves.filter(cve => cve.systemId === system.id && isVersionConfirmed(cve)).length;
    const state = system.scanState === 'checking' ? 'Consultando a NVD…' : system.scanState === 'complete' ? (count ? `${count} CVEs confirmadas para esta versão` : 'Consulta concluída · nenhuma CVE aplicável') : system.scanState === 'not_found' ? 'Produto/versão não identificado na NVD' : system.scanState === 'needs_choice' ? 'Aguardando seleção da variante do produto' : system.scanState === 'error' ? 'Consulta falhou · tente novamente' : 'Consulta pendente';
    return `<article class="system-card"><header><div><h3>${esc(system.name)}</h3><p>${esc(system.software)} · v${esc(system.version)}</p></div><span class="mini-tag">${esc(system.criticality)}</span></header><div class="system-meta"><div><b>Responsável:</b> ${esc(system.owner)}</div><div><b>CVEs com versão confirmada:</b> ${count}</div><div class="scan-state">${esc(state)}</div><div class="system-actions"><button class="button ghost refresh-system" type="button" data-refresh-system="${esc(system.id)}" ${system.scanState === 'checking' ? 'disabled' : ''}>Atualizar CVEs</button><button class="button danger delete-system" type="button" data-delete-system="${esc(system.id)}">Excluir sistema</button></div></div></article>`;
  }).join('');
  $('#empty-systems').classList.toggle('hidden', data.systems.length !== 0);
}
function renderHistory() {
  const entries = data.cves.flatMap(cve => (cve.history || []).map(event => ({...event,cve,system:getSystem(cve.systemId)}))).sort((a,b)=>b.at-a.at);
  $('#history-table').innerHTML = entries.map(entry=>`<tr><td>${dateLabel(entry.at)}</td><td class="score">${esc(entry.cve.id)}</td><td>${esc(entry.system?.name||'Sistema removido')}</td><td>${esc(statusLabel(entry.from))} → ${esc(statusLabel(entry.to))}</td><td>${esc(entry.owner||'Não informado')}</td></tr>`).join('');
  $('#empty-history').classList.toggle('hidden',entries.length>0);
}
function renderAll() { renderMetrics(); refreshSystemSelects(); renderCves(); renderSystems(); renderHistory(); }
function showNotice(message) { const notice=$('#notice'); notice.textContent=message; notice.classList.remove('hidden'); }
function showAppNotice(message) { const notice=$('#app-notice'); notice.textContent=message; notice.classList.remove('hidden'); }
function hideAppNotice() { $('#app-notice').classList.add('hidden'); }
function showCpeChooser(candidates, system, query = system.software, version = system.version) {
  const chooser = $('#cpe-chooser');
  $('#cpe-match-select').innerHTML = candidates.map((candidate,index)=>`<option value="${index}">${esc(candidate.title)} — ${esc(candidate.vendor)}:${esc(candidate.product)} ${esc(version)}</option>`).join('');
  chooser.classList.remove('hidden');
  chooser.dataset.systemId = system.id;
  chooser.dataset.query = query;
  chooser.dataset.version = version;
  chooser.dataset.candidates = JSON.stringify(candidates);
  history.replaceState(null,'','#cves');
  setView('cves');
}
function setView(view) { document.querySelectorAll('.view').forEach(section=>section.classList.toggle('active',section.id===view)); document.querySelectorAll('.nav-link').forEach(link=>link.classList.toggle('active',link.dataset.view===view)); const names={painel:'Visão geral da exposição',sistemas:'Inventário de sistemas',cves:'Consulta de vulnerabilidades',relatorios:'Relatórios e auditoria'}; $('#view-title').textContent=names[view]||names.painel; }

document.querySelectorAll('.nav-link').forEach(link=>link.addEventListener('click',event=>{event.preventDefault();history.replaceState(null,'','#'+link.dataset.view);setView(link.dataset.view)}));
['#add-system-button','#add-system-button-secondary'].forEach(selector=>$(selector).addEventListener('click',()=>$('#system-dialog').showModal()));
['#close-system-dialog','#cancel-system-dialog'].forEach(selector=>$(selector).addEventListener('click',()=>$('#system-dialog').close()));
$('#system-form').addEventListener('submit', event => { event.preventDefault(); const form = new FormData(event.currentTarget); const system={id:`sys-${Date.now()}`,name:form.get('name').trim(),software:form.get('software').trim(),version:form.get('version').trim(),criticality:form.get('criticality'),owner:form.get('owner').trim(),scanState:'pending'};data.systems.push(system);persist();event.currentTarget.reset();$('#system-dialog').close();renderAll();setView('sistemas');void analyzeSystem(system.id); });
$('#systems-grid').addEventListener('click',event=>{
  const deleteButton=event.target.closest('[data-delete-system]');
  if(deleteButton){
    const system=getSystem(deleteButton.dataset.deleteSystem);if(!system)return;
    const linkedCount=data.cves.filter(cve=>cve.systemId===system.id).length;
    const details=linkedCount?` O cadastro, ${linkedCount} CVE${linkedCount===1?'':'s'} vinculada${linkedCount===1?'':'s'} e o histórico delas serão removidos.`:' O cadastro será removido.';
    if(!window.confirm(`Excluir “${system.name}”?${details}`))return;
    data.systems=data.systems.filter(item=>item.id!==system.id);
    data.cves=data.cves.filter(cve=>cve.systemId!==system.id);
    persist();renderAll();hideAppNotice();return;
  }
  const refreshButton=event.target.closest('[data-refresh-system]');if(refreshButton)void analyzeSystem(refreshButton.dataset.refreshSystem);
});
$('#severity-filter').addEventListener('change',renderCves); $('#system-filter').addEventListener('change',renderCves); $('#clear-filters').addEventListener('click',()=>{$('#severity-filter').value='all';$('#system-filter').value='all';renderCves()});
$('#cve-table').addEventListener('change',event=>{const select=event.target.closest('.status-select');if(!select)return;const cve=data.cves.find(item=>item.id===select.dataset.cveId&&item.systemId===select.dataset.systemId);if(!cve)return;const from=cve.status||'open',to=select.value;if(from===to)return;const now=Date.now();cve.status=to;if(!cve.history)cve.history=[];cve.history.push({from,to,at:now,owner:getSystem(cve.systemId)?.owner||'Não informado'});if(to==='fixed')cve.resolvedAt=now;else delete cve.resolvedAt;persist();renderAll();});
$('#export-csv').addEventListener('click',()=>{const rows=[['Data','CVE','Sistema','Software','Versão','CVSS','Severidade','Status anterior','Status novo','Responsável'],...data.cves.flatMap(cve=>(cve.history||[]).map(event=>{const system=getSystem(cve.systemId);return[new Date(event.at).toISOString(),cve.id,system?.name||'Sistema removido',system?.software||'',system?.version||'',cve.score,severityLabel(cve.severity),statusLabel(event.from),statusLabel(event.to),event.owner||''];}))];const csv='\uFEFF'+rows.map(row=>row.map(value=>`"${String(value).replace(/"/g,'""')}"`).join(';')).join('\r\n');const link=document.createElement('a');link.href=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}));link.download=`vulntrack-historico-${new Date().toISOString().slice(0,10)}.csv`;link.click();URL.revokeObjectURL(link.href);});
$('#nvd-system').addEventListener('change',()=>{const s=getSystem($('#nvd-system').value);if(s){$('#nvd-query').value=s.software;$('#nvd-version').value=s.version;}});

function extractScore(cve) { const metrics=cve.metrics||{}; const all=[...(metrics.cvssMetricV40||[]),...(metrics.cvssMetricV31||[]),...(metrics.cvssMetricV30||[]),...(metrics.cvssMetricV2||[])]; const metric=all.find(item=>item.type==='Primary')||all[0]; return metric?.cvssData?.baseScore ?? null; }
function descriptionOf(cve) { return (cve.descriptions||[]).find(description=>description.lang==='en')?.value || (cve.descriptions||[])[0]?.value || 'Sem descrição disponível.'; }
function cpeExactVersion(cpeName,version) { const parts=cpeName.split(':'); if(parts.length<13)return null; parts[5]=version.trim(); return parts.join(':'); }
let nvdQueue=Promise.resolve(),lastNvdRequest=0;
function nvdJson(url) {
  const request=nvdQueue.then(async()=>{
    const delay=6100-(Date.now()-lastNvdRequest);
    if(delay>0)await new Promise(resolve=>setTimeout(resolve,delay));
    const response=await fetch(url);lastNvdRequest=Date.now();
    if(!response.ok) { if(response.status===403||response.status===429) throw new Error('A NVD está limitando consultas públicas no momento. Aguarde alguns segundos e tente novamente.'); throw new Error(`A NVD respondeu com código ${response.status}.`); }
    return response.json();
  });
  nvdQueue=request.catch(()=>{});
  return request;
}
async function findCpeCandidates(query,version) { const url=new URL('https://services.nvd.nist.gov/rest/json/cpes/2.0');url.searchParams.set('keywordSearch',query);url.searchParams.set('resultsPerPage','100');const payload=await nvdJson(url);const found=new Map();for(const item of payload.products||[]){const cpe=item.cpe;if(!cpe||cpe.deprecated)continue;const name=cpe.cpeName;const parts=name.split(':');if(parts.length<13)continue;const exact=cpeExactVersion(name,version);if(!exact)continue;const title=(cpe.titles||[]).find(entry=>entry.lang==='en')?.title||(cpe.titles||[])[0]?.title||`${parts[3]} ${parts[4]}`;const key=parts.slice(0,5).join(':');if(!found.has(key))found.set(key,{name:exact,title,vendor:parts[3],product:parts[4]});}return [...found.values()].sort((a,b)=>a.title.localeCompare(b.title)); }
function persistConfirmedResults(system,candidate,query,version,records) {
  const now=Date.now();
  for(const record of records){
    const existing=data.cves.find(item=>item.id===record.id&&item.systemId===system.id);
    if(existing)Object.assign(existing,record);
    else data.cves.push({...record,status:'open',createdAt:now,history:[]});
  }
  system.cpeName=candidate.name;system.scanState='complete';system.scanCveCount=records.length;system.lastCveCheck=now;delete system.scanError;delete system.cpeCandidates;
  persist();renderAll();
}
async function loadCvesForCpe(candidate,systemId,query,version) {
  const url=new URL('https://services.nvd.nist.gov/rest/json/cves/2.0');url.searchParams.set('cpeName',candidate.name);url.searchParams.set('resultsPerPage','2000');url.searchParams.set('isVulnerable','');
  const payload=await nvdJson(url);const system=getSystem(systemId);
  latestResults=(payload.vulnerabilities||[]).map(entry=>{const cve=entry.cve;const score=extractScore(cve);return{id:cve.id,systemId,score,severity:severity(score),description:descriptionOf(cve),source:'NVD · CPE',cpeName:candidate.name,software:query,version};}).sort((a,b)=>(b.score||0)-(a.score||0));
  if(system)persistConfirmedResults(system,candidate,query,version,latestResults);
  $('#nvd-results').classList.remove('hidden');$('#result-count').textContent=`${latestResults.length} CVEs para ${query} ${version}`;$('#cpe-confirmation').textContent=`CPE consultada: ${candidate.name}`;
  $('#result-list').innerHTML=latestResults.map(item=>`<article class="result"><div class="result-id">${esc(item.id)}</div><div class="result-score ${item.severity}">${item.score==null?'—':item.score.toFixed(1)}<small>${severityLabel(item.severity)}</small></div><div class="result-description">${esc(item.description)} <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.id)}" target="_blank" rel="noreferrer">Ver no NVD ↗</a></div></article>`).join('');
  return latestResults;
}
async function analyzeSystem(systemId) {
  const system=getSystem(systemId);if(!system||system.scanState==='checking')return;
  system.scanState='checking';delete system.scanError;persist();renderAll();showAppNotice(`Consultando ${system.software} ${system.version} na NVD…`);
  try{
    const candidates=await findCpeCandidates(system.software,system.version);
    if(!candidates.length){system.scanState='not_found';system.lastCveCheck=Date.now();system.scanError='CPE não encontrada';delete system.cpeCandidates;persist();renderAll();showAppNotice(`A NVD não encontrou uma correspondência de produto para ${system.software} ${system.version}. Confira o nome e a versão cadastrados.`);return;}
    if(candidates.length>1){system.scanState='needs_choice';system.cpeCandidates=candidates;persist();renderAll();showAppNotice(`A NVD encontrou variantes para ${system.software}. Escolha a variante correta para confirmar as CVEs.`);showCpeChooser(candidates,system);return;}
    const records=await loadCvesForCpe(candidates[0],system.id,system.software,system.version);
    showAppNotice(records.length?`Consulta concluída: ${records.length} CVEs aplicáveis a ${system.name} foram vinculadas ao painel.`:`Consulta concluída: nenhuma CVE aplicável foi encontrada para ${system.name} nessa versão.`);
  }catch(error){system.scanState='error';system.lastCveCheck=Date.now();system.scanError=error.message;persist();renderAll();showAppNotice(`Falha ao consultar ${system.software} na NVD: ${error.message}`);}
}
$('#nvd-form').addEventListener('submit',async event=>{
  event.preventDefault();$('#notice').classList.add('hidden');$('#cpe-chooser').classList.add('hidden');$('#nvd-results').classList.add('hidden');
  const system=getSystem($('#nvd-system').value);if(!system){showNotice('Cadastre um sistema antes de consultar.');return;}
  const query=system.software,version=system.version;$('#nvd-query').value=query;$('#nvd-version').value=version;$('#loading').classList.remove('hidden');
  try{
    const candidates=await findCpeCandidates(query,version);
    if(!candidates.length){system.scanState='not_found';system.lastCveCheck=Date.now();system.scanError='CPE não encontrada';persist();renderAll();showNotice(`A NVD não encontrou uma identificação CPE para “${query}” na versão “${version}”. Confira os dados do inventário; nenhuma CVE foi atribuída.`);return;}
    if(candidates.length===1){const records=await loadCvesForCpe(candidates[0],system.id,query,version);showAppNotice(`${records.length} CVEs aplicáveis vinculadas ao sistema “${system.name}”.`);return;}
    showCpeChooser(candidates,system,query,version);
  }catch(error){system.scanState='error';system.lastCveCheck=Date.now();system.scanError=error.message;persist();renderAll();showNotice(`Não foi possível consultar a NVD. ${error.message}`);}finally{$('#loading').classList.add('hidden');}
});
$('#confirm-cpe').addEventListener('click',async()=>{
  const chooser=$('#cpe-chooser'),candidates=JSON.parse(chooser.dataset.candidates||'[]'),candidate=candidates[Number($('#cpe-match-select').value)],system=getSystem(chooser.dataset.systemId);if(!candidate||!system)return;
  chooser.classList.add('hidden');$('#loading').classList.remove('hidden');$('#notice').classList.add('hidden');
  try{const records=await loadCvesForCpe(candidate,system.id,chooser.dataset.query,chooser.dataset.version);showAppNotice(`${records.length} CVEs aplicáveis vinculadas ao sistema “${system.name}”.`);}
  catch(error){system.scanState='error';system.lastCveCheck=Date.now();system.scanError=error.message;persist();renderAll();showNotice(`Não foi possível consultar a NVD. ${error.message}`);}
  finally{$('#loading').classList.add('hidden');}
});
window.addEventListener('hashchange',()=>setView(location.hash.slice(1)||'painel'));
renderAll();setView(location.hash.slice(1)||'painel');
for(const system of data.systems.filter(item=>!item.lastCveCheck&&item.scanState!=='needs_choice'))void analyzeSystem(system.id);
