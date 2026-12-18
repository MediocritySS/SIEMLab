"use strict";
const $ = id => document.getElementById(id);
const esc = v => String(v ?? "—").replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const nfmt = v => Number(v ?? 0).toLocaleString("ru-RU");
const pct = v => v == null ? "—" : (Number(v)*100).toLocaleString("ru-RU",{maximumFractionDigits:1})+"%";
const eventTypes = {auth_success:"Успешный вход",auth_failure:"Ошибка входа",privilege:"Привилегии",process:"Запуск процесса",file_access:"Доступ к файлу",network:"Сеть",log_clear:"Очистка журнала",credential_access:"Доступ к учётным данным",group_query:"Просмотр групп",audit_policy:"Политика аудита",auth_attempt:"Проверка аутентификации",account_management:"Управление учётными записями",group_management:"Управление группами",session:"Сеанс пользователя",object_access:"Доступ к объекту",registry:"Реестр",permissions:"Права доступа",process_exit:"Завершение процесса",service:"Службы",scheduled_task:"Запланированные задачи",system:"Системные события",device:"Устройства",other:"Прочее"};
const labels = {...eventTypes,high:"Высокая",medium:"Средняя",low:"Низкая",success:"Успех",failure:"Ошибка",unknown:"Неизвестно",rule:"Правило",neural:"BiLSTM",brute_force:"Подбор пароля",privilege_process:"Повышение привилегий",remote_access:"Удалённый доступ"};
const label = v => labels[v] || v || "—";
const eventTitle = e => e.attributes?.event_name || label(e.event_type);
const eventMeta = e => [label(e.event_type),e.attributes?.event_id ? "Event ID "+e.attributes.event_id : ""].filter(Boolean).join(" · ");
const time = v => String(v || "—").replace("T"," ").replace(/\.\d+\+00:00$/,"").replace("+00:00","");
const chip = v => '<span class="label '+esc(v)+'">'+esc(label(v))+'</span>';
const state = {page:"overview", stats:null, rules:[], events:[], alertOffset:0,eventOffset:0,limit:25};
const titles = {overview:"Обзор",alerts:"Оповещения",events:"Журнал событий",import:"Импорт журналов",rules:"Правила корреляции",model:"Нейросетевая модель"};
let toastTimer;
function toast(message){
  $("toast").textContent=message;$("toast").hidden=false;
  clearTimeout(toastTimer);toastTimer=setTimeout(()=>$("toast").hidden=true,4200);
}
async function api(path,method="GET",body){
  const response=await fetch("/api/"+path,{method,headers:body===undefined?{}:{"Content-Type":"application/json"},body:body===undefined?undefined:JSON.stringify(body)});
  const result=await response.json();
  if(!response.ok)throw new Error(result.error||("Ошибка HTTP "+response.status));
  return result;
}
async function task(button,fn){
  if(button)button.disabled=true;
  try{return await fn();}catch(e){toast(e.message);console.error(e);}
  finally{if(button)button.disabled=false;}
}
function nav(page){
  if(!titles[page])return;
  state.page=page;
  document.querySelectorAll(".page").forEach(x=>x.hidden=x.id!==page);
  document.querySelectorAll(".nav").forEach(x=>x.classList.toggle("active",x.dataset.page===page));
  $("crumb").textContent=titles[page];
  if(page==="alerts"){state.alertOffset=0;loadAlerts();}
  if(page==="events"){state.eventOffset=0;loadEvents();}
  if(page==="rules")loadRules();
  if(page==="model")loadModel();
  if(page==="overview")refresh();
  window.scrollTo({top:0,behavior:"instant"});
}
function bars(el, data){
  const rows=Object.entries(data||{}).sort((a,b)=>b[1]-a[1]);
  const max=Math.max(1,...rows.map(x=>x[1]));
  el.innerHTML=rows.length?rows.map(([k,v])=>'<div class="bar-row"><span>'+esc(label(k))+'</span><progress max="'+max+'" value="'+Number(v)+'" aria-label="'+esc(label(k))+'"></progress><strong>'+nfmt(v)+'</strong></div>').join(""):'<p class="empty">Пока нет данных</p>';
}
async function stats(){
  const s=await api("stats");state.stats=s;
  for(const key of ["events","alerts","high","sources"])$("stat-"+key).textContent=nfmt(s[key]);
  $("nav-count").textContent=nfmt(s.alerts);$("empty-demo").hidden=!!s.events;
  $("health").innerHTML="<i></i> Система доступна";$("health").classList.remove("offline");
  $("model-status").textContent=s.model_loaded?"BiLSTM готова к работе":"Модель не загружена";
  $("window-status").textContent=s.model_loaded?"Окно "+s.window_size+" · шаг "+s.window_step:"Активны доступные правила";
  bars($("event-bars"),s.event_types);bars($("detector-bars"),s.detectors);
  return s;
}
function alertRow(a,recent=false){
  const head='<tr data-id="'+a.id+'"><td>'+chip(a.severity)+'</td><td><button class="table-link" data-alert="'+a.id+'">'+esc(a.title)+'</button><div class="muted">'+esc(a.rule_id)+'</div></td><td>'+esc(a.source)+'</td>';
  return head+(recent?'<td>'+chip(a.detector)+'</td>':'<td>'+pct(a.probability)+'<div class="muted">'+esc(label(a.detector))+'</div></td><td>'+nfmt(a.event_count)+'</td>')+'<td>'+esc(time(a.end))+'</td></tr>';
}
function emptyRow(cols,msg="Нет записей по выбранным условиям"){return '<tr><td class="empty" colspan="'+cols+'">'+esc(msg)+'</td></tr>';}
async function recent(){
  const a=await api("alerts?limit=6");
  $("recent-alerts").innerHTML=a.items.map(x=>alertRow(x,true)).join("")||emptyRow(5,"Оповещений пока нет");
}
async function refresh(){
  try{await stats(); await recent();}
  catch(e){$("health").innerHTML="<i></i> Нет подключения";$("health").classList.add("offline");toast("Не удалось подключиться к SIEM: "+e.message);}
}
function pagination(el,result,change){
  const first=result.total?result.offset+1:0,last=Math.min(result.offset+result.limit,result.total);
  el.innerHTML='<span>Записи '+nfmt(first)+'–'+nfmt(last)+' из '+nfmt(result.total)+'</span><div><button class="button secondary prev" '+(result.offset===0?"disabled":"")+'>← Назад</button><button class="button secondary next" '+(last===result.total?"disabled":"")+'>Вперёд →</button></div>';
  el.querySelector(".prev").onclick=()=>change(Math.max(0,result.offset-result.limit));
  el.querySelector(".next").onclick=()=>change(result.offset+result.limit);
}
function searchPath(type,filters,offset){
  const p=new URLSearchParams({limit:state.limit,offset});
  Object.entries(filters).forEach(([k,v])=>{if(v)p.set(k,v);});
  return type+"?"+p.toString();
}
let alertRequest=0,eventRequest=0;
async function loadAlerts(){
  const serial=++alertRequest;
  try{
    const a=await api(searchPath("alerts",{q:$("alert-search").value,severity:$("alert-severity").value,detector:$("alert-detector").value},state.alertOffset));
    if(serial!==alertRequest)return;
    $("alerts-body").innerHTML=a.items.map(x=>alertRow(x)).join("")||emptyRow(6);
    pagination($("alert-pagination"),a,v=>{state.alertOffset=v;loadAlerts();});
  }catch(e){toast(e.message);}
}
async function loadEvents(){
  const serial=++eventRequest;
  try{
    const result=await api(searchPath("events",{q:$("event-search").value,event_type:$("event-type").value,result:$("event-result").value},state.eventOffset));
    if(serial!==eventRequest)return;
    state.events=result.items;
    $("events-body").innerHTML=result.items.map(e=>'<tr data-id="'+e.id+'"><td><button class="table-link" data-event="'+e.id+'">'+esc(time(e.timestamp))+'</button></td><td>'+esc(e.source)+'</td><td><strong class="event-name">'+esc(eventTitle(e))+'</strong>'+(e.attributes?.event_id?'<div class="muted">'+esc(eventMeta(e))+'</div>':'')+'</td><td>'+esc(e.subject)+'</td><td>'+esc(e.object)+'</td><td>'+chip(e.result)+'</td></tr>').join("")||emptyRow(6);
    pagination($("event-pagination"),result,v=>{state.eventOffset=v;loadEvents();});
  }catch(e){toast(e.message);}
}
function kv(rows){return '<div class="kv">'+rows.map(([k,v])=>'<div><span>'+esc(k)+'</span><strong>'+esc(v)+'</strong></div>').join("")+'</div>';}
function showDialog(kicker,title,content,aid){
  $("detail-kicker").textContent=kicker;$("detail-title").textContent=title;$("detail-content").innerHTML=content;
  $("export-alert").hidden=!aid;
  if(aid)$("export-alert").href="/api/alerts/"+aid+"/export";
  if(!$("detail").open)$("detail").showModal();
}
function evidence(e){
  return '<details class="evidence"><summary>#'+esc(e.id)+' · '+esc(time(e.timestamp))+' · '+esc(eventTitle(e))+' · '+esc(e.subject)+'</summary>'
    +(e.attention!=null?'<div class="attention"><progress max="1" value="'+Number(e.attention)+'" aria-label="Вес внимания"></progress> Вес внимания: '+pct(e.attention)+'</div>':'')
    +kv([["Источник",e.source],["Объект",e.object],["Результат",label(e.result)]])
    +'<h3>Исходная запись</h3><pre>'+esc(e.raw)+'</pre><h3>Дополнительные атрибуты</h3><pre>'+esc(JSON.stringify(e.attributes,null,2))+'</pre></details>';
}
async function openAlert(id){
  try{
    const a=await api("alerts/"+id);
    const info=kv([["Критичность",label(a.severity)],["Детектор",label(a.detector)],["Источник",a.source],["Вероятность",pct(a.probability)],["Начало UTC",time(a.start)],["Конец UTC",time(a.end)],["Правило / модель",a.rule_id],["Объединённые окна",a.windows_count]]);
    showDialog("ОПОВЕЩЕНИЕ #"+id,a.title,'<p>'+esc(a.description)+'</p>'+info+'<h3>Связанные события ('+a.events.length+')</h3>'+(a.detector==="neural"?'<p class="muted">Веса внимания относятся к окну с максимальной оценкой. Они не являются доказательством причины инцидента.</p>':'')+a.events.map(evidence).join(""),id);
  }catch(e){toast(e.message);}
}
function openEvent(id){
  const e=state.events.find(x=>x.id===id);if(!e)return;
  const sourceNames={audit_keywords:"Признак аудита Windows",event_id:"Семантика кода события",unknown:"Нет достоверного признака",conflicting_audit_keywords:"Противоречивые признаки аудита"};
  showDialog("НОРМАЛИЗОВАННОЕ СОБЫТИЕ #"+id,eventTitle(e),kv([["Время UTC",time(e.timestamp)],["Источник",e.source],["Субъект",e.subject],["Объект",e.object],["Результат",label(e.result)],["Категория",label(e.event_type)],["Код события",e.attributes?.event_id||"—"],["Основание результата",sourceNames[e.attributes?.result_source]||"—"]])+'<p class="note">Результат операции не является оценкой её безопасности. Даже успешно выполненное действие может требовать анализа.</p><h3>Исходная запись</h3><pre>'+esc(e.raw)+'</pre><h3>Атрибуты JSON</h3><pre>'+esc(JSON.stringify(e.attributes,null,2))+'</pre>');
}
function importResult(r){
  $("import-result").hidden=false;$("import-result").classList.toggle("error",!!r.errors_count&&!r.parsed);
  $("import-result").innerHTML='<strong>Обработка завершена</strong><p>Разобрано: '+nfmt(r.parsed)+' · Добавлено: '+nfmt(r.inserted)+' · Дубликаты: '+nfmt(r.duplicates)+' · Ошибки: '+nfmt(r.errors_count)+'</p><p>Оповещений в базе: '+nfmt(r.alerts)+' · Время: '+esc(r.seconds)+' с</p>'+(r.errors?.length?'<details><summary>Диагностика</summary><pre>'+esc(r.errors.join("\n"))+'</pre></details>':'');
}
async function collectLocalWindows(){
  const b=$("collect-button"), out=$("collect-result"), progress=$("collect-progress");
  if(b.disabled)return;
  b.disabled=true;out.hidden=true;progress.textContent="Чтение журнала Windows, конвертация и корреляция…";
  try{
    const r=await api("windows/collect","POST",{channel:$("collect-channel").value,limit:Number($("collect-count").value)});
    out.classList.toggle("error",!r.parsed);
    out.innerHTML='<strong>'+(!r.parsed?'Нет обработанных событий':'Журнал получен и проверен')+'</strong><p>Канал: '+esc(r.channel)+' · Получено: '+nfmt(r.collected)+' · Разобрано: '+nfmt(r.parsed)+' · Добавлено: '+nfmt(r.inserted)+' · Дубликаты: '+nfmt(r.duplicates)+' · Ошибки: '+nfmt(r.errors_count)+'</p><p>Оповещений в базе: '+nfmt(r.alerts)+' · Полное время: '+esc(r.seconds)+' с</p>'
      +'<div class="collect-export"><a class="button secondary" download href="/api/windows/export/'+encodeURIComponent(r.export_name)+'">⇩ Скачать JSON</a><button id="collect-view-alerts" class="button secondary" type="button">Оповещения →</button><code>'+esc(r.export_path)+'</code></div>'
      +(r.errors?.length?'<details><summary>Диагностика</summary><pre>'+esc(r.errors.join("\n"))+'</pre></details>':'');
    out.hidden=false;$("collect-view-alerts").onclick=()=>nav("alerts");
    await refresh();
    toast("Журнал "+r.channel+" обработан: "+nfmt(r.inserted)+" новых событий");
  }catch(e){
    out.hidden=false;out.classList.add("error");
    out.innerHTML='<strong>Не удалось получить журнал</strong><p>'+esc(e.message)+'</p>';
    toast(e.message);
  }finally{b.disabled=false;progress.textContent="";}
}
async function demo(button){
  await task(button,async()=>{
    const r=await api("demo","POST",{});
    toast("Добавлено "+r.inserted+" событий; оповещений: "+r.alerts);
    await refresh();
    if(state.page==="import"){const files=r.files;importResult({parsed:files.reduce((s,x)=>s+x.parsed,0),inserted:r.inserted,duplicates:files.reduce((s,x)=>s+x.duplicates,0),errors_count:files.reduce((s,x)=>s+x.errors_count,0),alerts:r.alerts,seconds:files.reduce((s,x)=>s+x.seconds,0).toFixed(3),errors:files.flatMap(x=>x.errors)});}
  });
}
async function loadRules(){
  try{
    state.rules=await api("rules");
    $("rules-list").innerHTML=state.rules.map((r,i)=>'<article class="panel rule-card"><div class="rule-top"><span class="tag">'+esc(r.id)+'</span><label class="toggle"><input type="checkbox" data-rule="'+i+'" '+(r.enabled?"checked":"")+'> '+(r.enabled?"Включено":"Выключено")+'</label></div><h2>'+esc(r.name)+'</h2><p>'+esc(r.description||"")+'</p><div class="rule-meta">'+chip(r.severity)+'<span class="tag">Окно '+r.window_seconds+' с</span><span class="tag">Группировка: '+esc(r.group_by.join(", "))+'</span></div><div class="rule-steps">'+r.steps.map(s=>esc(label(s.event_type))+(s.count>1?" ×"+s.count:"")+(s.process_in?" ("+esc(s.process_in.join(", "))+")":"")).join(" → ")+'</div></article>').join("")||'<p>Нет правил. Добавьте их в JSON-редакторе.</p>';
    $("rules-json").value=JSON.stringify(state.rules,null,2);
  }catch(e){toast(e.message);}
}
async function saveRules(rules){
  const r=await api("rules","PUT",rules);
  toast("Правила сохранены · оповещений: "+r.alerts);
  await loadRules();await refresh();
}
async function loadModel(){
  try{
    const [s,m]=await Promise.all([api("stats"),api("model")]);
    $("model-health").textContent=s.model_loaded?"Модель загружена":"Модель недоступна";$("model-health").classList.toggle("offline",!s.model_loaded);
    if(!m){$("model-content").innerHTML='<article class="panel"><p>Нет протокола обучения. Запустите train.py.</p></article>';return;}
    const t=m.test;
    $("model-content").innerHTML='<div class="stats-grid model-kpis">'+[["Полнота",pct(t.recall),"Доля найденных аномалий"],["Точность",pct(t.precision),"Доля верных оповещений"],["F1",pct(t.f1),"Баланс полноты и точности"],["Ложные оповещения",pct(t.false_alert_share),"FP / (TP + FP)"]].map(([a,b,c])=>'<article class="stat"><div class="stat-label">'+a+'</div><strong>'+b+'</strong><span>'+c+'</span></article>').join("")+'</div><article class="panel"><div class="panel-head"><div><h2>Архитектура и параметры</h2><p>Порядок обработки каждого окна</p></div><span class="tag">CPU · PyTorch</span></div><div class="architecture">'+[["Признаки","Категории + числа"],["Embedding","Векторы"],["BiLSTM","Прямо / обратно"],["Attention","Веса событий"],["Sigmoid","Вероятность"]].map(([a,b])=>'<div class="arch-step"><strong>'+a+'</strong>'+b+'</div>').join("<span>→</span>")+'</div>'+kv([["Длина окна",s.window_size+" событий"],["Шаг окна",s.window_step+" событий"],["Порог предупреждения",pct(s.warning_threshold)],["Порог инцидента",pct(s.incident_threshold)],["Скрытых единиц",m.hidden],["Случайное зерно",m.seed]])+'</article><div class="model-grid"><article class="panel"><h2>Тестовая выборка</h2><p class="muted">Непересекающиеся синтетические периоды</p>'+kv([["Обучение",nfmt(m.sizes.train)],["Валидация",nfmt(m.sizes.validation)],["Тест",nfmt(m.sizes.test)],["Эпохи",m.history.length],["TP / FN",t.tp+" / "+t.fn],["TN / FP",t.tn+" / "+t.fp]])+'</article><article class="panel"><h2>Полнота по сценариям</h2><p class="muted">Доля верно классифицированных аномальных окон</p><div class="bars">'+Object.entries(m.scenario_recall).map(([k,v])=>'<div class="bar-row"><span>'+esc(label(k))+'</span><progress max="1" value="'+Number(v)+'"></progress><strong>'+pct(v)+'</strong></div>').join("")+'</div></article></div><p class="note">'+esc(m.limitation)+' Веса внимания — ориентир для анализа, а не причинное объяснение. Правила дополняют модель на известных сценариях.</p>';
  }catch(e){toast(e.message);}
}
document.querySelectorAll(".nav").forEach(b=>b.onclick=()=>nav(b.dataset.page));
document.querySelectorAll("[data-go]").forEach(b=>b.onclick=()=>nav(b.dataset.go));
$("refresh").onclick=()=>task($("refresh"),async()=>{await refresh();if(state.page==="alerts")await loadAlerts();if(state.page==="events")await loadEvents();if(state.page==="model")await loadModel();if(state.page==="rules")await loadRules();});
document.addEventListener("click",e=>{
  const a=e.target.closest("[data-alert]"),v=e.target.closest("[data-event]");
  if(a){openAlert(Number(a.dataset.alert));return;}
  if(v){openEvent(Number(v.dataset.event));return;}
  const row=e.target.closest("tr[data-id]");
  if(row){if(row.closest("#events-body"))openEvent(Number(row.dataset.id));else openAlert(Number(row.dataset.id));}
});
$("close-detail").onclick=$("detail-close-bottom").onclick=()=>$("detail").close();
$("demo-home").onclick=()=>demo($("demo-home"));$("demo-import").onclick=()=>demo($("demo-import"));
$("year").value=new Date().getFullYear();
$("file").onchange=async()=>{
  const f=$("file").files[0];if(!f)return;
  if(f.size>15*1024*1024){toast("Файл больше 15 МБ");$("file").value="";return;}
  try{
    const b=await f.arrayBuffer(),a=new Uint8Array(b);
    let text;
    if(a[0]===255&&a[1]===254)text=new TextDecoder("utf-16le").decode(b);
    else if(a[0]===254&&a[1]===255)text=new TextDecoder("utf-16be").decode(b);
    else{try{text=new TextDecoder("utf-8",{fatal:true}).decode(b);}catch{text=new TextDecoder("windows-1251").decode(b);}}
    $("log-text").value=text;$("file-label").textContent=f.name;
  }catch(e){toast("Не удалось прочитать файл: "+e.message);}
};
$("import-form").onsubmit=e=>{
  e.preventDefault();
  task($("import-button"),async()=>{
    const text=$("log-text").value;if(!text.trim())throw new Error("Выберите файл или вставьте текст");
    $("import-progress").textContent="Обработка…";$("import-result").hidden=true;
    try{
      const r=await api("import","POST",{text,format:$("format").value,year:Number($("year").value)||null});
      importResult(r);await refresh();
    }finally{$("import-progress").textContent="";}
  });
};
$("collect-form").onsubmit=e=>{e.preventDefault();collectLocalWindows();};
$("recalculate").onclick=()=>task($("recalculate"),async()=>{const r=await api("correlate","POST",{});toast("Корреляция завершена: "+r.alerts+" оповещений");await refresh();await loadAlerts();});
let debounceAlert,debounceEvent;
$("alert-search").oninput=()=>{clearTimeout(debounceAlert);debounceAlert=setTimeout(()=>{state.alertOffset=0;loadAlerts();},250);};
$("event-search").oninput=()=>{clearTimeout(debounceEvent);debounceEvent=setTimeout(()=>{state.eventOffset=0;loadEvents();},250);};
["alert-severity","alert-detector"].forEach(id=>$(id).onchange=()=>{state.alertOffset=0;loadAlerts();});
["event-type","event-result"].forEach(id=>$(id).onchange=()=>{state.eventOffset=0;loadEvents();});
Object.keys(eventTypes).forEach(k=>{const o=document.createElement("option");o.value=k;o.textContent=label(k);$("event-type").append(o);});
$("rules-list").onchange=e=>{
  if(e.target.dataset.rule===undefined)return;
  const rules=JSON.parse(JSON.stringify(state.rules));rules[Number(e.target.dataset.rule)].enabled=e.target.checked;
  task(e.target,async()=>{try{await saveRules(rules);}catch(error){await loadRules();throw error;}});
};
$("edit-rules").onclick=()=>{$("rule-editor").hidden=false;$("rules-json").focus();};
$("cancel-rules").onclick=()=>{$("rule-editor").hidden=true;$("rules-json").value=JSON.stringify(state.rules,null,2);};
$("save-rules").onclick=()=>task($("save-rules"),async()=>{await saveRules(JSON.parse($("rules-json").value));$("rule-editor").hidden=true;});
refresh();
