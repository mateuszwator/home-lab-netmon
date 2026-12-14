#pragma once
// Strona WWW (serwowana pod "/"). Dane z netmon/status, odświeżanie co 5 s.

static const char INDEX_HTML[] = R"rawliteral(<!doctype html>
<html lang="pl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Sieć domowa</title>
<style>
body{font-family:sans-serif;max-width:46em;margin:0 auto;padding:8px}
table{border-collapse:collapse;width:100%;margin-bottom:1em}
th,td{border:1px solid #888;padding:4px 6px;text-align:left;vertical-align:top;overflow-wrap:break-word}
.nw{white-space:nowrap}
.bad{color:#d00;font-weight:bold}
.off{opacity:.6}
input[type=text]{width:12em;max-width:100%}
svg{display:block;width:100%;height:90px;border:1px solid #888}
.ax{display:flex;justify-content:space-between;font-size:small}
#quick p,#phq p{border:1px solid #888;padding:6px 8px;margin:0 0 8px;overflow:hidden}
.r{float:right}
.r button{font-size:1.1em;padding:.3em .9em;margin-left:4px}
.ok{color:#080}
@media (prefers-color-scheme:dark){.ok{color:#5d5}}
</style></head><body>
<h3>Sieć domowa</h3>
<p id="info">ładowanie...</p>
<div id="alarm"></div>
<div id="quick"></div>
<div id="phq"></div>
<table><tbody id="infra"></tbody></table>
<h4>Raspberry Pi</h4>
<table><tbody id="pi"></tbody></table>
<h4>Internet, ostatnie 24 h</h4>
<div id="chart">ładowanie...</div>
<p><small id="chartinfo"></small></p>
<table><tbody id="out"></tbody></table>
<h4 id="hh">Urządzenia</h4>
<table>
<thead><tr><th>Nazwa</th><th>Stan</th><th></th></tr></thead>
<tbody id="hosts"></tbody>
</table>
<p id="msg"></p>
<h4>Zdarzenia</h4>
<table><tbody id="ev"></tbody></table>
<details><summary>Wi-Fi w okolicy (diagnostyka)</summary>
<p><button onclick="wscan()">Skanuj</button> <small>ok. 3 s; ESP32 widzi tylko pasmo 2,4 GHz</small></p>
<p id="wsi"></p><table><tbody id="ws"></tbody></table></details>
<p><small id="esp"></small></p>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
function dur(s){if(s<60)return s+' s';let m=Math.floor(s/60);if(m<60)return m+' min';let h=Math.floor(m/60);if(h<24)return h+' h '+m%60+' min';return Math.floor(h/24)+' d '+h%24+' h'}
function hm(t){return new Date(t*1000).toTimeString().slice(0,5)}
let D=null,editing=null;
async function post(path,data){
  const r=await fetch('netmon/'+path,{method:'POST',headers:{'X-Netmon':'1'},body:new URLSearchParams(data)}).catch(()=>null);
  return r&&r.ok;
}
async function wake(id){$('msg').textContent='wysyłanie...';$('msg').textContent=await post('wake',{id})?'wysłano magic packet':'błąd';load()}
function edit(id){editing=id;render()}
function cancel(){editing=null;render()}
async function save(id){
  const ok=await post('host',{id,name:$('e_name').value,wake:$('e_wake').checked?1:0,alerts:$('e_alerts').checked?1:0,port:$('e_port').value||0});
  $('msg').textContent=ok?'zapisano':'błąd zapisu';editing=null;load();
}
async function gwAccept(){if(confirm('Na pewno wymieniono router? Jeśli nie, to może być atak.')){await post('gwaccept',{});load()}}
async function forget(id){if(confirm('Usunąć z listy?')){await post('forget',{id});editing=null;load()}}
function render(){
  const d=D;if(!d)return;
  const g=d.gw||{};
  $('alarm').innerHTML=!g.alarm?'':'<p class="bad" style="border:2px solid #d00;padding:8px">UWAGA: pod adresem routera odpowiada inne urządzenie '+
    '(MAC '+esc(g.bad)+' zamiast '+esc(g.mac)+'). Możliwe, że ktoś w sieci podszywa się pod router i podsłuchuje ruch (ARP spoofing). '+
    'Jeśli właśnie wymieniono router (np. dostawca dał nowy), kliknij: <button onclick="gwAccept()">To nowy router, zapamiętaj</button></p>';
  $('infra').innerHTML=d.infra.map((c,i)=>{
    const st=!c.checked?'sprawdzam...':c.up?'OK'+(c.rtt>=0?' ('+c.rtt+' ms)':''):'<span class="bad">NIE ODPOWIADA</span>';
    const mac=i==0&&g.mac?'<br>MAC '+esc(g.mac)+(g.alarm?' <span class="bad">(PODMIENIONY)</span>':''):'';
    return '<tr><td>'+esc(c.name)+'<br><small>'+esc(c.ip)+mac+'</small></td><td>'+st+'<br><small>od '+dur(c.since)+'</small></td></tr>';
  }).join('')+((d.pi&&d.pi.net)||[]).map(r=>'<tr><td>'+esc(r[0])+'</td><td>'+(r[2]?'<span class="bad">'+esc(r[1])+'</span>':esc(r[1]))+'</td></tr>').join('');
  let pi;
  if(!d.pi)pi='<tr><td>brak danych od Pi (skrypt pi-status nie działa?)</td></tr>';
  else{
    pi=d.pi.rows.map(r=>'<tr><td>'+esc(r[0])+'</td><td>'+(r[2]?'<span class="bad">'+esc(r[1])+'</span>':esc(r[1]))+'</td></tr>').join('');
    if(d.piAge>d.piStale)pi='<tr><td colspan="2" class="bad">Pi nie przysyła danych od '+dur(d.piAge)+' (poniżej stare dane)</td></tr>'+pi;
  }
  $('pi').innerHTML=pi;
  const vend=(d.pi&&d.pi.vendors)||{};
  // stan usługi (np. pulpitu zdalnego) przy urządzeniu
  const svc=h=>!h.port||!h.online?'':h.portUp==1?'<span class="ok">'+esc(h.portName)+': gotowy</span>':
    h.portUp==0?esc(h.portName)+': nie odpowiada':esc(h.portName)+': sprawdzam...';
  // szybkie budzenie na górze strony
  $('quick').innerHTML=d.hosts.filter(h=>h.wake).map(h=>{
    let st,btn='';
    if(d.wake.id==h.id)st=d.wake.net?'działa w sieci, czekam na: '+esc(h.portName||'')+' ('+d.wake.elapsed+' s)':'budzę... ('+d.wake.elapsed+' s)';
    else if(h.online)st='<span class="ok">włączony</span>'+(h.port?' · '+svc(h):'');
    else{st=h.unseen?'wyłączony':'wyłączony od '+dur(h.since);btn='<span class="r"><button onclick="wake(\''+h.id+'\')">Obudź</button></span>'}
    return '<p>'+btn+'<b>'+esc(h.name||h.ip)+'</b><br>'+st+'</p>';
  }).join('');
  const hs=d.hosts.slice().sort((a,b)=>(!!b.name-!!a.name)||(b.online-a.online)||
    (+a.ip.split('.')[3]||0)-(+b.ip.split('.')[3]||0));
  $('hh').textContent='Urządzenia ('+hs.filter(h=>h.online).length+' online z '+hs.length+')';
  $('hosts').innerHTML=hs.map(h=>{
    const name=h.name?esc(h.name):'<i>bez nazwy</i>';
    const v=vend[h.mac];
    const info=(h.ip?esc(h.ip)+'<br>':'')+esc(h.mac)+(h.rnd?' (losowy)':'')+(h.shared?' (za wzmacniaczem)':'')+(v?'<br>'+esc(v):'');
    let st=h.online?'online':(h.alerts?'<span class="bad">offline</span>':'offline');
    st+='<br><small>'+(h.unseen&&!h.online?'nie widziany od startu ESP32':'od '+dur(h.since))+'</small>';
    if(svc(h))st+='<br><small>'+svc(h)+'</small>';
    let act='';
    if(h.wake){const busy=d.wake.id==h.id;
      if(busy)act+='<button disabled>czekam '+d.wake.elapsed+' s</button> ';
      else if(!h.online)act+='<button onclick="wake(\''+h.id+'\')">Obudź</button> '}
    act+='<a href="#" onclick="edit(\''+h.id+'\');return false">edytuj</a>';
    let row='<tr class="'+(h.online?'':'off')+'"><td>'+name+'<br><small>'+info+'</small></td><td class="nw">'+st+'</td><td>'+act+'</td></tr>';
    if(editing==h.id)row+='<tr><td colspan="3">Nazwa: <input type="text" id="e_name" maxlength="32" value="'+esc(h.name)+'"><br>'+
      '<label><input type="checkbox" id="e_wake"'+(h.wake?' checked':'')+'> przycisk Obudź (Wake-on-LAN)</label><br>'+
      '<label><input type="checkbox" id="e_alerts"'+(h.alerts?' checked':'')+'> zdarzenie, gdy przestanie odpowiadać</label><br>'+
      'Sprawdzaj port: <input type="number" id="e_port" min="0" max="65535" style="width:6em" value="'+(h.port||'')+'"> '+
      '<small>(3389 = pulpit zdalny, puste = nie sprawdzaj)</small><br>'+
      '<button onclick="save(\''+h.id+'\')">Zapisz</button> <button onclick="cancel()">Anuluj</button>'+
      (h.online?'':' <button onclick="forget(\''+h.id+'\')">Usuń z listy</button>')+'</td></tr>';
    return row;
  }).join('')||'<tr><td colspan="3">trwa pierwszy skan sieci...</td></tr>';
  $('ev').innerHTML=d.events.map(e=>'<tr><td>'+(e.t?hm(e.t):dur(e.ago)+' temu')+'</td><td>'+esc(e.msg)+'</td></tr>').join('')
    ||'<tr><td>brak</td></tr>';
  const sc=d.scan.running?'skan sieci: '+d.scan.progress+'%':'skan sieci co '+d.scan.every+' s'+(d.scan.ago>=0?' (ostatni '+dur(d.scan.ago)+' temu)':'');
  $('info').innerHTML=(d.now?'stan z '+hm(d.now)+', ':'')+sc+' · <a href="'+esc(d.pihole)+'">Pi-hole</a>';
  $('esp').textContent='ESP32 '+d.ip+', Wi-Fi '+d.rssi+' dBm przez '+d.ap+', działa od '+dur(d.uptime);
}
async function load(){
  try{D=await (await fetch('netmon/status',{cache:'no-store'})).json()}
  catch(e){$('info').textContent='brak połączenia z ESP32';return}
  if(!editing)render();
}
function dm(t){const x=new Date(t*1000);return x.getDate()+'.'+String(x.getMonth()+1).padStart(2,'0')+' '+x.toTimeString().slice(0,5)}
async function loadHist(){
  let H;
  try{H=await (await fetch('netmon/history',{cache:'no-store'})).json()}catch(e){return}
  const r=H.rtt,n=r.length,h=60;
  let ok=0,fail=0,sum=0,mx=0;const avgs=[];
  for(const b of r)if(b){ok+=b[2];fail+=b[3];if(b[0]!==null){sum+=b[0]*b[2];avgs.push(b[0]);mx=Math.max(mx,b[1])}}
  if(!ok&&!fail){$('chart').textContent='brak danych (zbierane od uruchomienia ESP32)';$('chartinfo').textContent=''}
  else{
    avgs.sort((a,b)=>a-b);
    const top=Math.max(30,Math.ceil((avgs.length?avgs[Math.floor(avgs.length*.95)]:30)*1.5/10)*10);
    let s='<svg viewBox="0 0 '+n+' '+h+'" preserveAspectRatio="none">';
    for(let i=0;i<n;i++){const b=r[i];if(!b)continue;
      if(!b[2]){s+='<rect x="'+i+'" y="0" width="1" height="'+h+'" fill="#d00"/>';continue}
      const y=h-Math.min(b[0],top)/top*h;
      s+='<rect x="'+i+'" y="'+y+'" width="1" height="'+(h-y)+'" fill="currentColor" opacity=".6"/>';
      if(b[3])s+='<rect x="'+i+'" y="0" width="1" height="8" fill="#d00"/>';
    }
    $('chart').innerHTML=s+'</svg><div class="ax"><span>24 h temu</span><span>12 h</span><span>teraz</span></div>';
    $('chartinfo').textContent='ping do 1.1.1.1 co 30 s: średnio '+Math.round(sum/Math.max(ok,1))+' ms, najwięcej '+mx+
      ' ms, bez odpowiedzi '+(100*fail/(ok+fail)).toFixed(1)+'%. Skala do '+top+' ms, czerwone = brak odpowiedzi.';
  }
  $('out').innerHTML='<tr><th>Przerwa</th><th>Długość</th><th>Co</th></tr>'+(H.outages.map(o=>
    '<tr><td class="nw">'+(o.s?dm(o.s):'?')+'</td><td class="nw">'+dur(o.d)+'</td><td>'+esc(o.n)+'</td></tr>').join('')
    ||'<tr><td colspan="3">brak przerw</td></tr>');
}
// Skan Wi-Fi: nasze punkty dostępu (ta sama nazwa sieci) na górze, potem obce wg siły sygnału
function q(r){return r>=-60?'<span class="ok">dobry</span>':r>=-70?'średni':r>=-78?'<span class="bad">słaby</span>':'<span class="bad">bardzo słaby</span>'}
async function wscan(){
  $('wsi').textContent='skanowanie...';
  let W;try{W=await (await fetch('netmon/wifiscan',{cache:'no-store'})).json()}catch(e){$('wsi').textContent='błąd';return}
  const own=D&&D.hosts?Object.fromEntries(D.hosts.filter(h=>h.name).map(h=>[h.mac.toLowerCase(),h.name])):{};
  const ssid=(W.nets.find(n=>n.bssid==W.bssid)||{}).ssid;
  const ns=W.nets.sort((a,b)=>((b.ssid==ssid)-(a.ssid==ssid))||(b.rssi-a.rssi));
  const per={};for(const n of W.nets)per[n.ch]=(per[n.ch]||0)+1;
  $('wsi').innerHTML='ESP32 na kanale '+W.ch+'. Sieci na kanałach: '+Object.keys(per).sort((a,b)=>a-b).map(c=>c+': '+per[c]).join(', ')+
    '<br><small>Najmniej zakłóceń dają kanały 1, 6 i 11 z małą liczbą sieci.</small>';
  $('ws').innerHTML='<tr><th>Sieć</th><th>Kanał</th><th>Sygnał</th></tr>'+ns.map(n=>{
    const me=n.bssid==W.bssid,nm=own[n.bssid.toLowerCase()];
    return '<tr><td>'+(n.ssid==ssid?'<b>'+esc(n.ssid)+'</b>':esc(n.ssid||'(ukryta)'))+(me?' (ESP32 tutaj)':'')+'<br><small>'+esc(n.bssid)+(nm?' · '+esc(nm):'')+' · '+esc(n.enc)+'</small></td>'+
      '<td>'+n.ch+'</td><td class="nw">'+n.rssi+' dBm<br><small>'+q(n.rssi)+'</small></td></tr>'}).join('');
}
// Pi-hole: wstrzymanie blokowania (pomocnik na Pi, tylko przez adres https Tailscale)
const PH=location.protocol==='https:';
let P=null;
async function loadPh(){
  if(!PH){$('phq').innerHTML='<p><b>Pi-hole</b><br><small>wstrzymywanie dostępne po wejściu przez adres https Tailscale</small></p>';return}
  try{const r=await fetch('pihole-ctl/status',{cache:'no-store'});P=r.ok?await r.json():{err:1}}catch(e){P={err:1}}
  let h='<b>Pi-hole</b><br>';
  if(P.err)h+='<span class="bad">brak połączenia z pomocnikiem pihole-ctl</span>';
  else if(P.blocking==='enabled')h='<span class="r"><button onclick="phPause(300)">Wstrzymaj 5 min</button><button onclick="phPause(1800)">30 min</button></span>'+h+'<span class="ok">blokuje reklamy</span>';
  else h='<span class="r"><button onclick="phResume()">Wznów</button></span>'+h+'<span class="bad">WSTRZYMANY</span>'+(P.timer?', jeszcze '+dur(Math.round(P.timer)):' (bez limitu czasu)');
  $('phq').innerHTML='<p>'+h+'</p>';
}
async function phCall(p){$('phq').innerHTML='<p>Pi-hole: chwila...</p>';await fetch('pihole-ctl/'+p,{method:'POST',headers:{'X-Netmon':'1'}}).catch(()=>0);loadPh()}
function phPause(s){phCall('pause?s='+s)}
function phResume(){phCall('resume')}
load();setInterval(load,5000);
loadPh();setInterval(loadPh,5000);
loadHist();setInterval(loadHist,60000);
</script></body></html>)rawliteral";
