import json
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import policy_manager as pm

# ==============================================================================
#  ADMIN WEB UI HTML (Enhanced with Alerts)
# ==============================================================================

ADMIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SDN Admin Panel - University Campus</title>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600&family=IBM+Plex+Sans:wght@300;400;600;700&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#0f1117;--panel:#181c27;--panel2:#1e2235;--border:#252c42;
  --accent:#4f8ef7;--accent2:#2563eb;--green:#22c55e;--red:#ef4444;
  --amber:#f59e0b;--text:#e2e8f0;--muted:#64748b;--mono:'IBM Plex Mono',monospace;
}
*{margin:0;padding:0;box-sizing:border-box;}
body{background:var(--bg);color:var(--text);font-family:'IBM Plex Sans',sans-serif;
     min-height:100vh;display:flex;flex-direction:column;}

header{background:var(--panel);border-bottom:1px solid var(--border);
       padding:0 24px;height:56px;display:flex;align-items:center;
       justify-content:space-between;flex-shrink:0;position:sticky;top:0;z-index:50;}
.logo{display:flex;align-items:center;gap:10px;font-weight:700;font-size:.95rem;
      letter-spacing:.06em;text-transform:uppercase;color:var(--accent);}
.logo-icon{width:30px;height:30px;border-radius:6px;background:var(--accent2);
           display:flex;align-items:center;justify-content:center;font-size:14px;}
.hstats{display:flex;gap:20px;}
.hstat{text-align:right;}
.hstat-n{font-family:var(--mono);font-size:1.1rem;font-weight:600;color:var(--accent);}
.hstat-l{font-size:.65rem;color:var(--muted);text-transform:uppercase;letter-spacing:.1em;}

.layout{display:flex;flex:1;overflow:hidden;}
nav{width:190px;background:var(--panel);border-right:1px solid var(--border);
    display:flex;flex-direction:column;gap:2px;padding:16px 10px;flex-shrink:0;}
.nav-btn{padding:9px 14px;border-radius:6px;font-size:.82rem;font-weight:400;
         cursor:pointer;border:none;background:transparent;color:var(--muted);
         text-align:left;width:100%;transition:all .15s;display:flex;align-items:center;gap:9px;}
.nav-btn:hover{background:var(--panel2);color:var(--text);}
.nav-btn.active{background:rgba(79,142,247,.14);color:var(--accent);font-weight:600;}
.nav-icon{font-size:15px;width:18px;text-align:center;}
.nav-sep{height:1px;background:var(--border);margin:8px 4px;}

main{flex:1;overflow-y:auto;padding:24px;}
main::-webkit-scrollbar{width:5px;}
main::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px;}

.page{display:none;}
.page.active{display:block;}

h2{font-size:1.1rem;font-weight:700;margin-bottom:4px;letter-spacing:.03em;}
.page-sub{font-size:.8rem;color:var(--muted);margin-bottom:20px;}

.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;
      padding:20px;margin-bottom:18px;}
.card-title{font-size:.7rem;font-weight:700;letter-spacing:.14em;text-transform:uppercase;
            color:var(--muted);margin-bottom:14px;}

.stat-row{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px;}
.stat-card{background:var(--panel);border:1px solid var(--border);border-radius:10px;
           padding:16px 20px;}
.stat-num{font-family:var(--mono);font-size:1.8rem;font-weight:600;line-height:1;}
.stat-lbl{font-size:.65rem;color:var(--muted);text-transform:uppercase;letter-spacing:.1em;margin-top:4px;}
.s-blue{color:var(--accent);}
.s-green{color:var(--green);}
.s-red{color:var(--red);}
.s-amber{color:var(--amber);}

table{width:100%;border-collapse:collapse;font-size:.82rem;}
th{text-align:left;font-size:.65rem;font-weight:700;letter-spacing:.12em;
   text-transform:uppercase;color:var(--muted);padding:8px 12px;
   border-bottom:1px solid var(--border);}
td{padding:9px 12px;border-bottom:1px solid rgba(37,44,66,.6);}
tr:last-child td{border-bottom:none;}
tr:hover td{background:rgba(255,255,255,.02);}

.badge{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;
       border-radius:20px;font-size:.72rem;font-weight:600;font-family:var(--mono);}
.badge-green{background:rgba(34,197,94,.12);color:var(--green);border:1px solid rgba(34,197,94,.25);}
.badge-red{background:rgba(239,68,68,.12);color:var(--red);border:1px solid rgba(239,68,68,.25);}
.badge-blue{background:rgba(79,142,247,.12);color:var(--accent);border:1px solid rgba(79,142,247,.25);}
.badge-amber{background:rgba(245,158,11,.12);color:var(--amber);border:1px solid rgba(245,158,11,.25);}
.dot{width:6px;height:6px;border-radius:50%;display:inline-block;}

.form-row{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap;margin-bottom:14px;}
.form-group{display:flex;flex-direction:column;gap:5px;}
label{font-size:.7rem;font-weight:600;color:var(--muted);letter-spacing:.08em;text-transform:uppercase;}
select,input[type=number],input[type=text]{
  background:var(--panel2);border:1px solid var(--border);border-radius:6px;
  color:var(--text);padding:7px 11px;font-size:.82rem;font-family:inherit;outline:none;}
select:focus,input:focus{border-color:var(--accent);}

.btn{padding:8px 16px;border-radius:6px;font-size:.8rem;font-weight:600;
     cursor:pointer;border:none;transition:all .15s;font-family:inherit;}
.btn-primary{background:var(--accent2);color:#fff;}
.btn-danger{background:rgba(239,68,68,.15);color:var(--red);border:1px solid rgba(239,68,68,.3);}
.btn-success{background:rgba(34,197,94,.15);color:var(--green);border:1px solid rgba(34,197,94,.3);}

.matrix-wrap{overflow-x:auto;}
.matrix{border-collapse:collapse;font-size:.72rem;font-family:var(--mono);}
.matrix th,.matrix td{padding:5px 8px;text-align:center;border:1px solid var(--border);min-width:52px;}
.matrix th{background:var(--panel2);font-size:.62rem;color:var(--muted);}
.matrix .row-hdr{background:var(--panel2);font-weight:600;color:var(--muted);text-align:left;padding-left:10px;white-space:nowrap;}
.cell-allow{background:rgba(34,197,94,.15);color:var(--green);cursor:pointer;font-weight:700;}
.cell-block{background:rgba(239,68,68,.1);color:rgba(239,68,68,.5);cursor:pointer;}
.cell-self{background:var(--panel2);color:var(--muted);cursor:default;}
.cell-label{display:block;font-size:.62rem;letter-spacing:.08em;}

.qos-row{display:flex;align-items:center;gap:14px;margin-bottom:14px;}
.qos-label{width:140px;font-size:.8rem;flex-shrink:0;}
.qos-vlan{font-family:var(--mono);font-size:.7rem;color:var(--muted);width:55px;}
input[type=range]{flex:1;accent-color:var(--accent);cursor:pointer;}
.qos-val{font-family:var(--mono);font-size:.85rem;font-weight:600;color:var(--accent);width:38px;text-align:right;}

/* LOG STYLING */
.log-action-allow{color:var(--green);}
.log-action-drop {color:var(--red);}
.log-action-fwd  {color:var(--accent);}
.log-action-alert{color:#fff;background:var(--red);padding:2px 6px;border-radius:4px;font-weight:700;}
.row-alert{background:rgba(239,68,68,.08);}
.error-bar{display:none;margin-bottom:12px;padding:9px 12px;border:1px solid rgba(239,68,68,.35);
           background:rgba(239,68,68,.10);color:var(--red);border-radius:6px;font-size:.78rem;}
.error-bar.show{display:block;}

#toast{position:fixed;bottom:24px;right:24px;background:var(--panel);
       border:1px solid var(--green);border-radius:8px;padding:12px 18px;
       font-size:.82rem;color:var(--green);opacity:0;transition:opacity .3s;
       z-index:999;pointer-events:none;}
#toast.alert{border-color:var(--red);color:var(--red);}
#toast.show{opacity:1;}
</style>
</head>
<body>

<header>
  <div class="logo"><div class="logo-icon">[*]</div>University SDN Admin</div>
  <div class="hstats">
    <div class="hstat"><div class="hstat-n" id="h-pktin">0</div><div class="hstat-l">Packets In</div></div>
    <div class="hstat"><div class="hstat-n s-red" id="h-pkdrop">0</div><div class="hstat-l">Dropped</div></div>
    <div class="hstat"><div class="hstat-n s-green" id="h-flows">0</div><div class="hstat-l">Flows</div></div>
  </div>
</header>

<div class="layout">
  <nav>
    <button class="nav-btn active" onclick="showPage('dashboard')" id="nb-dashboard"><span class="nav-icon">[o]</span> Dashboard</button>
    <button class="nav-btn" onclick="showPage('firewall')" id="nb-firewall"><span class="nav-icon">[+]</span> Firewall</button>
    <button class="nav-btn" onclick="showPage('acl')" id="nb-acl"><span class="nav-icon">[#]</span> ACL Policy</button>
    <button class="nav-btn" onclick="showPage('qos')" id="nb-qos"><span class="nav-icon">[~]</span> QoS</button>
    <div class="nav-sep"></div>
    <button class="nav-btn" onclick="showPage('log')" id="nb-log"><span class="nav-icon">[=]</span> Event Log</button>
  </nav>

  <main>
    <div id="ui-error" class="error-bar"></div>
    <div class="page active" id="page-dashboard">
      <h2>Network Dashboard</h2>
      <p class="page-sub">Live overview of campus network activity</p>
      <div class="stat-row">
        <div class="stat-card"><div class="stat-num s-blue" id="s-pktin">0</div><div class="stat-lbl">Packets In</div></div>
        <div class="stat-card"><div class="stat-num s-green" id="s-pkfwd">0</div><div class="stat-lbl">Forwarded</div></div>
        <div class="stat-card"><div class="stat-num s-red" id="s-pkdrop">0</div><div class="stat-lbl">Dropped</div></div>
        <div class="stat-card"><div class="stat-num s-amber" id="s-flows">0</div><div class="stat-lbl">Flows Installed</div></div>
      </div>
      <div class="card">
        <div class="card-title">Active Switches</div>
        <table id="switch-table-wrap"><thead><tr><th>Switch</th><th>DPID</th><th>Status</th><th>Role</th></tr></thead><tbody id="switch-table"></tbody></table>
      </div>
      <div class="card"><div class="card-title">VLAN Summary</div><table><thead><tr><th>VLAN</th><th>Name</th><th>Subnet</th><th>Priority</th><th>Status</th></tr></thead><tbody id="vlan-table"></tbody></table></div>
    </div>

    <div class="page" id="page-firewall">
      <h2>Firewall Rules</h2>
      <p class="page-sub">Block specific TCP/UDP ports. Changes are applied <b>immediately</b> to all flows.</p>
      <div class="card">
        <div class="card-title">Add Port Block Rule</div>
        <div class="form-row">
          <div class="form-group"><label>Protocol</label><select id="fw-proto"><option value="tcp">TCP</option><option value="udp">UDP</option></select></div>
          <div class="form-group"><label>Port</label><input type="number" id="fw-port" min="1" max="65535" style="width:100px"></div>
          <button class="btn btn-danger" onclick="addFwRule()">+ Block Port</button>
        </div>
      </div>
      <div class="card"><div class="card-title">Active Blocked Ports</div><table><thead><tr><th>Protocol</th><th>Port</th><th>Action</th></tr></thead><tbody id="fw-rules-table"></tbody></table></div>
    </div>

    <div class="page" id="page-acl">
      <h2>Inter-VLAN Access Control</h2>
      <p class="page-sub">Manage bidirectional subnet connectivity. Click a cell to allow or block both directions immediately.</p>
      <div class="card"><div class="card-title">ACL Matrix (Click to toggle)</div><div class="matrix-wrap"><table class="matrix" id="acl-matrix"></table></div></div>
    </div>

    <div class="page" id="page-qos">
      <h2>Quality of Service</h2>
      <p class="page-sub">VLAN priorities (1-500). Higher values = faster processing. Applied <b>immediately</b>.</p>
      <div class="card"><div id="qos-sliders"></div><button class="btn btn-primary" style="margin-top:10px" onclick="saveQos()">Save & Refresh Network</button></div>
    </div>

    <div class="page" id="page-log">
      <h2>Event & Alert Log</h2>
      <p class="page-sub">Real-time network events and link failure alerts.</p>
      <div class="card" style="padding:0"><table><thead><tr><th style="width:70px">Time</th><th style="width:80px">Action</th><th>Source</th><th>Destination</th><th>Details</th><th style="width:80px">VLAN</th></tr></thead><tbody id="log-table"></tbody></table></div>
    </div>
  </main>
</div>

<div id="toast"></div>

<script>
const VLANS = [
  {id:10,name:"Admin Office A"}, {id:20,name:"HOD & Staff"}, {id:30,name:"Computer Lab A"},
  {id:40,name:"Student WiFi A"}, {id:50,name:"Library"}, {id:60,name:"Admin Office B"},
  {id:70,name:"Computer Lab B"}, {id:80,name:"Student WiFi B"}
];

let state = { stats: {}, switches: [], blocked_tcp: [], blocked_udp: [], acl: {}, qos: {}, log: [] };
let lastAlertKey = null;
let alertPollReady = false;

function setUiError(msg=''){
  const el=document.getElementById('ui-error');
  el.textContent=msg;
  el.classList.toggle('show', !!msg);
}

function showPage(name){
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b=>b.classList.remove('active'));
  document.getElementById('page-'+name).classList.add('active');
  document.getElementById('nb-'+name).classList.add('active');
  poll();
}

function toast(msg, kind='ok'){
  const t=document.getElementById('toast');
  t.textContent=msg;
  t.className = kind === 'alert' ? 'alert show' : 'show';
  setTimeout(()=>t.classList.remove('show'),2500);
}

function notifyNewAlert(log){
  const alert = (log||[]).find(e=>e.action==='ALERT');
  if(!alert) return;
  const key = alert.time + '|' + alert.reason;
  if(!alertPollReady){
    lastAlertKey = key;
    alertPollReady = true;
    return;
  }
  if(key !== lastAlertKey){
    lastAlertKey = key;
    toast('ALERT: ' + alert.reason, 'alert');
  }
}

async function api(path, body=null){
  const opts = body ? {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)} : {};
  const res = await fetch(path, opts);
  if(!res.ok) throw new Error(path + ' failed with HTTP ' + res.status);
  return res.json();
}

async function addFwRule(){
  const proto=document.getElementById('fw-proto').value, port=parseInt(document.getElementById('fw-port').value);
  if(!port) return;
  const r = await api('/api/firewall/add', {proto, port});
  if(r.ok){ toast('Port '+port+' blocked immediately'); poll(); }
}

async function removeFwRule(proto, port){
  const r = await api('/api/firewall/remove', {proto, port});
  if(r.ok){ toast('Port '+port+' unblocked'); poll(); }
}

async function toggleAcl(src, dst){
  const key=src+','+dst, allow=!state.acl[key];
  try{
    const r = await api('/api/acl/set', {src_vlan:src, dst_vlan:dst, allow});
    if(r.ok){
      state.acl[src+','+dst] = allow;
      state.acl[dst+','+src] = allow;
      toast('ACL '+src+' <-> '+dst+' '+(allow?'allowed':'blocked'));
      renderAclMatrix();
      poll();
    }
  }catch(e){
    setUiError(e.message);
    toast('ACL update failed', 'alert');
  }
}

async function saveQos(){
  const r = await api('/api/qos/set', {priorities: state.qos});
  if(r.ok){ toast('QoS priorities saved and network refreshed'); }
}

function renderDashboard(){
  const s = state.stats;
  const loggedDrops = (state.log||[]).filter(e=>e.action==='DROP').length;
  const dropCount = Math.max(s.packets_drop||0, loggedDrops);
  ['pktin','pkfwd','pkdrop','flows'].forEach(k=>{
    const map={pktin:'packets_in',pkfwd:'packets_fwd',pkdrop:'packets_drop',flows:'flows_installed'};
    const val = k === 'pkdrop' ? dropCount : (s[map[k]]||0);
    document.getElementById('s-'+k).textContent=val.toLocaleString();
  });
  document.getElementById('h-pktin').textContent=(s.packets_in||0).toLocaleString();
  document.getElementById('h-pkdrop').textContent=dropCount.toLocaleString();
  document.getElementById('h-flows').textContent=(s.flows_installed||0).toLocaleString();

  const swt = document.getElementById('switch-table');
  swt.innerHTML = state.switches.length ? state.switches.map(sw=>`<tr><td class="mono">s${sw.num}</td><td class="mono" style="color:var(--muted)">${sw.dpid}</td><td><span class="badge badge-green"><span class="dot" style="background:var(--green)"></span>Connected</span></td><td>${sw.role}</td></tr>`).join('') : '<tr><td colspan="4" style="text-align:center">No switches</td></tr>';

  const vt = document.getElementById('vlan-table');
  vt.innerHTML = VLANS.map(v=>`<tr><td class="mono">VLAN ${v.id}</td><td>${v.name}</td><td class="mono" style="color:var(--muted)">10.0.${v.id}.0/24</td><td><span class="mono" style="color:var(--amber)">${state.qos[v.id]||100}</span></td><td><span class="badge badge-green">Active</span></td></tr>`).join('');
}

function renderFwTable(){
  const tb = document.getElementById('fw-rules-table');
  let rows = state.blocked_tcp.map(p=>`<tr><td><span class="badge badge-blue">TCP</span></td><td class="mono">${p}</td><td><button class="btn btn-success" onclick="removeFwRule('tcp',${p})">Unblock</button></td></tr>`);
  rows = rows.concat(state.blocked_udp.map(p=>`<tr><td><span class="badge badge-amber">UDP</span></td><td class="mono">${p}</td><td><button class="btn btn-success" onclick="removeFwRule('udp',${p})">Unblock</button></td></tr>`));
  tb.innerHTML = rows.length ? rows.join('') : '<tr><td colspan="3" style="text-align:center">No blocks</td></tr>';
}

function renderAclMatrix(){
  const tbl = document.getElementById('acl-matrix');
  let html = '<thead><tr><th>SRC \\ DST</th>' + VLANS.map(v=>`<th>V${v.id}</th>`).join('') + '</tr></thead><tbody>';
  VLANS.forEach(sv=>{
    html += `<tr><td class="row-hdr">VLAN ${sv.id}<br><span style="font-size:.6rem">${sv.name}</span></td>`;
    VLANS.forEach(dv=>{
      if(sv.id===dv.id) html += `<td class="cell-self">-</td>`;
      else {
        const allowed = !!state.acl[sv.id+','+dv.id];
        html += `<td class="${allowed?'cell-allow':'cell-block'}" onclick="toggleAcl(${sv.id},${dv.id})"><span class="cell-label">${allowed?'ALLOW':'BLOCK'}</span></td>`;
      }
    });
    html += '</tr>';
  });
  tbl.innerHTML = html + '</tbody>';
}

function renderQosSliders(){
  const wrap = document.getElementById('qos-sliders');
  wrap.innerHTML = VLANS.map(v=>`<div class="qos-row"><span class="qos-label">${v.name}</span><span class="qos-vlan">VLAN ${v.id}</span><input type="range" min="1" max="500" value="${state.qos[v.id]||100}" oninput="this.nextElementSibling.textContent=this.value;state.qos[${v.id}]=+this.value"><span class="qos-val">${state.qos[v.id]||100}</span></div>`).join('');
}

function renderLog(){
  const tb = document.getElementById('log-table');
  tb.innerHTML = state.log.length ? state.log.map(e=>{
    const cls = e.action==='ALERT'?'log-action-alert':(e.action==='DROP'?'log-action-drop':(e.action==='FWD'?'log-action-fwd':'log-action-allow'));
    const rowCls = e.action==='ALERT'?'row-alert':'';
    return `<tr class="${rowCls}"><td class="mono" style="color:var(--muted)">${e.time}</td><td class="mono"><span class="${cls}">${e.action}</span></td><td class="mono">${e.src||'-'}</td><td class="mono">${e.dst||'-'}</td><td style="font-size:.76rem">${e.reason}</td><td class="mono">${e.vlan!=null?'V'+e.vlan:'-'}</td></tr>`;
  }).join('') : '<tr><td colspan="6" style="text-align:center;padding:20px">No events</td></tr>';
}

async function poll(){
  try{
    const data = await api('/api/state');
    setUiError('');
    state.stats = data.stats; state.switches = data.switches;
    state.blocked_tcp = data.blocked_tcp; state.blocked_udp = data.blocked_udp;
    state.acl = {}; (data.acl||[]).forEach(([s,d])=>{ state.acl[s+','+d]=true; });
    state.qos = data.qos; state.log = data.log;
    notifyNewAlert(data.log);

    renderDashboard();
    const active = document.querySelector('.page.active')?.id?.replace('page-','');
    if(active==='firewall') renderFwTable();
    if(active==='acl') renderAclMatrix();
    if(active==='qos') renderQosSliders();
    if(active==='log') renderLog();
  }catch(e){
    setUiError('Admin UI cannot load controller state: '+e.message);
  }
}

poll(); setInterval(poll, 3000);
</script>
</body>
</html>"""


# ==============================================================================
#  HTTP API HANDLER
# ==============================================================================

_controller_ref = None

SWITCH_ROLE = {
    1:"Core-A1", 2:"Core-A2", 3:"Admin-Dist", 4:"Acad-Dist",
    5:"Lab-Dist", 6:"Lib-Dist", 7:"Admin-Access", 8:"HOD-Access",
    9:"Lab-Access", 10:"Student-AP", 11:"Library-Access",
    12:"Core-B1", 13:"Core-B2", 14:"B-Admin", 15:"B-Lab", 16:"B-Student-AP",
}

class AdminHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ('/', '/index.html'):
            self._send(200, 'text/html', ADMIN_HTML.encode())
        elif path == '/api/state':
            self._send(200, 'application/json', json.dumps(self._build_state()).encode())
        else:
            self._send(404, 'text/plain', b'Not found')

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(length)) if length else {}
        modified = False

        if path == '/api/firewall/add':
            proto = body.get('proto', 'tcp')
            port = int(body.get('port', 0))
            if 1 <= port <= 65535:
                with pm._policy_lock:
                    if proto == 'tcp': pm.BLOCKED_TCP_PORTS.add(port)
                    else: pm.BLOCKED_UDP_PORTS.add(port)
                modified = True
                self._send(200, 'application/json', b'{"ok":true}')

        elif path == '/api/firewall/remove':
            proto = body.get('proto', 'tcp')
            port = int(body.get('port', 0))
            with pm._policy_lock:
                if proto == 'tcp': pm.BLOCKED_TCP_PORTS.discard(port)
                else: pm.BLOCKED_UDP_PORTS.discard(port)
            modified = True
            self._send(200, 'application/json', b'{"ok":true}')

        elif path == '/api/acl/set':
            src = int(body.get('src_vlan', 0))
            dst = int(body.get('dst_vlan', 0))
            allow = bool(body.get('allow', False))
            with pm._policy_lock:
                if allow:
                    pm.INTER_VLAN_POLICY[(src, dst)] = True
                    pm.INTER_VLAN_POLICY[(dst, src)] = True
                else:
                    pm.INTER_VLAN_POLICY.pop((src, dst), None)
                    pm.INTER_VLAN_POLICY.pop((dst, src), None)
            modified = True
            self._send(200, 'application/json', b'{"ok":true}')

        elif path == '/api/qos/set':
            priorities = body.get('priorities', {})
            with pm._policy_lock:
                for vid, prio in priorities.items():
                    pm.VLAN_PRIORITY[int(vid)] = max(1, min(500, int(prio)))
            modified = True
            self._send(200, 'application/json', b'{"ok":true}')
        else:
            self._send(404, 'application/json', b'{"ok":false}')

        if modified and _controller_ref:
            _controller_ref.refresh_network_flows()

    def _build_state(self):
        with pm._policy_lock:
            b_tcp = sorted(pm.BLOCKED_TCP_PORTS)
            b_udp = sorted(pm.BLOCKED_UDP_PORTS)
            acl = [[s, d] for (s, d) in pm.INTER_VLAN_POLICY.keys()]
            qos = dict(pm.VLAN_PRIORITY)
        with pm._stats_lock: stats = dict(pm.STATS)
        with pm._log_lock: log = list(pm.FW_LOG)[:60]

        switches = []
        if _controller_ref:
            for dpid in sorted(_controller_ref.datapaths.keys()):
                num = dpid & 0xFF
                switches.append({"dpid": "%016x" % dpid, "num": num, "role": SWITCH_ROLE.get(num, "Switch")})

        return {"stats": stats, "switches": switches, "blocked_tcp": b_tcp, "blocked_udp": b_udp, "acl": acl, "qos": qos, "log": log}

    def _send(self, code, ct, body):
        self.send_response(code)
        self.send_header('Content-Type', ct)
        self.send_header('Content-Length', len(body))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

def start_admin_server(controller, port=8080):
    global _controller_ref
    _controller_ref = controller
    srv = HTTPServer(('0.0.0.0', port), AdminHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
