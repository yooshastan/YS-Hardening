'use strict';
const $ = id => document.getElementById(id);
const base = '/system/bin/sh /data/adb/modules/ys_hardening/webui.sh ';
const fixed = new Set(['status','diagnostics','counters','apply','stop','profile home','profile public','profile cellular','auto on','auto off','network enroll','network clear','watch on','watch off','audit-check','backup','restore-config']);
let state = {}, busy = false, serial = 0, bridgeStalled = false;
const txt = (id,value) => {$(id).textContent = String(value);};
function notice(message) {txt('notice',message);}
function lockUI(value) {busy = value;document.querySelectorAll('button:not([data-page])').forEach(b=>b.disabled=value || bridgeStalled);}
function allowed(command) {return fixed.has(command) || /^device (add|remove) [0-9a-fA-F:.]{1,39}$/.test(command);}
function exec(command) {
  if (!allowed(command)) return Promise.reject(new Error('Command not allowed'));
  if (!window.ksu || typeof window.ksu.exec !== 'function') return Promise.reject(new Error('Compatible root bridge unavailable. Open from a supported module manager or use ADB.'));
  return new Promise((resolve,reject)=>{
    const cb='ysHardeningResult'+(++serial);
    const timeout=setTimeout(()=>{bridgeStalled=true;delete window[cb];reject(new Error('Bridge timed out; operation may still be running. Reopen WebUI and check status before retrying.'));},65000);
    window[cb]=(code,stdout,stderr)=>{clearTimeout(timeout);delete window[cb];resolve({code:Number(code),out:String(stdout||''),err:String(stderr||'')});};
    try{window.ksu.exec(base+command,'{}',cb);}catch(e){clearTimeout(timeout);delete window[cb];reject(e);}
  });
}
function parse(out) {
  const next={devices:[]};
  out.split(/\r?\n/).forEach(line=>{const m=line.match(/^([a-z][a-z0-9_]*)=(.*)$/);if(!m)return;if(m[1]==='device4'||m[1]==='device6')next.devices.push(m[2]);else next[m[1]]=m[2];});return next;
}
function render(next,code) {
  state=next;const good=code===0&&next.integrity==='pass'&&next.enabled==='yes';
  txt('health',good?'Protection intact':'Attention required');$('health').className=good?'good':'warning';
  txt('healthDetail',good?'Exact owned rules match the selected profile.':'Not verified, disabled, transitioning or mismatched. Review diagnostics.');
  txt('ipv4',next.ipv4||'Unknown');txt('ipv6',next.ipv6||'Unknown');txt('rules4',(next.rules4||'—')+' rules');txt('rules6',(next.rules6||'—')+' rules');
  txt('network',({wifi:'Wi-Fi',cellular:'Cellular',unknown:'Unknown'})[next.detected]||'Unknown');txt('networkDetail','Target: '+(next.target||'unknown')+(next.network_match==='yes'?' · enrolled Wi-Fi match':''));txt('mode',next.mode||'Unknown');
  const anchors=(prefix)=>[next[prefix+'4'],next[prefix+'6']].filter(v=>v==='anchor-present').length+' / 2 observed';
  txt('managerFamily',next.manager_family||'Unknown');txt('androidAPI',next.android_api||'Unknown');txt('kernelRelease',next.kernel_release||'Unknown');txt('afwall',anchors('afwall'));txt('wonhee',anchors('wonhee'));txt('selinux',next.selinux||'Unknown');txt('monitor',next.auto_paused==='yes'?'Paused — review':next.monitor_lock==='present'?'Lock present':'Not observed');
  const age=next.audit_time?Math.max(0,Math.floor(Date.now()/1000)-Number(next.audit_time)):null;
  txt('watchDetail',(next.watch==='yes'?'Enabled':'Disabled')+' · last result: '+(next.audit_result||'not-run')+(age!==null&&Number.isFinite(age)?' ('+age+'s ago'+(age>150?', stale':'')+')':''));txt('watchToggle',next.watch==='yes'?'Disable':'Enable');
  txt('backupDetail',next.backup==='yes'?'Local backup available':'No local backup');
  txt('autoDetail',next.mode==='auto'?'Opted in · '+(next.auto_paused==='yes'?'paused':'experimental'):'Disabled · manual override');txt('autoToggle',next.mode==='auto'?'Disable':'Enable');
  txt('enrollment',next.network_enrolled==='yes'?'One Wi-Fi fingerprint enrolled'+(next.network_match==='yes'?' · matches current network':' · not matched'):'No trusted Wi-Fi enrolled');
  document.querySelectorAll('[data-profile]').forEach(b=>{b.classList.toggle('selected',next.mode==='manual'&&next.profile===b.dataset.profile);b.setAttribute('aria-pressed',String(next.mode==='manual'&&next.profile===b.dataset.profile));});
  $('devicesList').replaceChildren();if(!next.devices.length){const p=document.createElement('p');p.className='muted';p.textContent='No trusted devices.';$('devicesList').append(p);}
  next.devices.forEach(ip=>{if(!/^[0-9a-fA-F:.]{1,39}$/.test(ip))return;const row=document.createElement('div'),label=document.createElement('span'),button=document.createElement('button');label.textContent=ip;button.textContent='Remove';button.className='secondary';button.disabled=busy||bridgeStalled;button.addEventListener('click',()=>mutate('device remove '+ip,'Remove this trusted device?'));row.append(label,button);$('devicesList').append(row);});
}
async function refresh() {const res=await exec('status');render(parse(res.out),res.code);return res;}
async function run(fn){if(busy||bridgeStalled)return;lockUI(true);try{await fn();}catch(e){notice(String(e.message||e));}finally{lockUI(false);}}
function mutate(command,promptText){if(!confirm(promptText))return;run(async()=>{notice('Applying local configuration…');const result=await exec(command);$('report').value=result.out+'\n'+result.err;const status=await refresh();notice(result.code===0?'Command completed. '+(status.code===0?'Status refreshed.':'Status requires review.'):'Operation failed (exit '+result.code+'). Stay offline if rules are inconsistent; review Activity.');});}
$('refresh').addEventListener('click',()=>run(async()=>{notice('Checking…');const res=await refresh();notice(res.code===0?'Status refreshed.':'Integrity check returned '+res.code+'. Review diagnostics.');}));
document.querySelectorAll('[data-page]').forEach(b=>b.addEventListener('click',()=>{document.querySelectorAll('.page').forEach(p=>p.hidden=p.id!==b.dataset.page);document.querySelectorAll('[data-page]').forEach(n=>n.removeAttribute('aria-current'));b.setAttribute('aria-current','page');window.scrollTo(0,0);}));
document.querySelectorAll('[data-profile]').forEach(b=>b.addEventListener('click',()=>mutate('profile '+b.dataset.profile,'Switch profile and disable automatic mode? First test offline with Wonhee stopped. Home permits configured trusted-device exceptions.')));
$('autoToggle').addEventListener('click',()=>{if(state.mode==='auto')mutate('auto off','Disable automatic switching and keep the currently selected target as manual?');else mutate('auto on','Enable experimental automatic switching? Network identifiers can be spoofed; polling leaves transition windows. Test using non-sensitive traffic.');});
$('enroll').addEventListener('click',()=>mutate('network enroll','Enroll the current validated default Wi-Fi? Only do this on your own trusted network. SSID/BSSID/gateway are not authenticated identities.'));
$('clearNetwork').addEventListener('click',()=>mutate('network clear','Forget the enrolled Wi-Fi fingerprint? Automatic mode will use Public for Wi-Fi.'));
$('addDevice').addEventListener('click',()=>{const ip=$('address').value.trim();if(!/^[0-9a-fA-F:.]{1,39}$/.test(ip)){notice('Enter a literal private IPv4 or local IPv6 address.');return;}mutate('device add '+ip,'Allow this IP as a KDE Connect selector in Home only? The address is not authenticated.');});
$('watchToggle').addEventListener('click',()=>mutate('watch '+(state.watch==='yes'?'off':'on'),'Change optional read-only integrity watch?'));
$('auditNow').addEventListener('click',()=>run(async()=>{const res=await exec('audit-check');$('report').value=res.out+'\n'+res.err;await refresh();notice(res.code===0?'Audit completed; review result.':'Audit requires attention.');}));
$('backup').addEventListener('click',()=>mutate('backup','Save configuration locally, replacing any previous backup?'));
$('restoreBackup').addEventListener('click',()=>mutate('restore-config','Restore saved configuration? Stop Wonhee and go offline first. The saved mode may be automatic.'));
$('apply').addEventListener('click',()=>mutate('apply','Reconcile recognized rules to saved configuration? Stop Wonhee and go offline first.'));
$('stop').addEventListener('click',()=>mutate('stop','Disable YS Hardening and remove its owned rules? Stop Wonhee and go offline first. This reduces inbound protection.'));
for(const command of ['counters','diagnostics'])$(command).addEventListener('click',()=>run(async()=>{notice('Collecting local report…');const res=await exec(command);$('report').value=res.out+'\n'+res.err;notice(res.code===0?'Report ready. Review before sharing.':'Report returned '+res.code+'.');}));
$('copyReport').addEventListener('click',()=>run(async()=>{try{await navigator.clipboard.writeText($('report').value);notice('Report copied.');}catch(e){$('report').focus();$('report').select();notice('Report selected. Use the system copy menu.');}}));
try{const saved=localStorage.getItem('ys-theme');if(['pink','dark','light','system'].includes(saved))document.documentElement.dataset.theme=saved;}catch(e){}$('theme').value=document.documentElement.dataset.theme;$('theme').addEventListener('change',()=>{const t=$('theme').value;if(!['pink','dark','light','system'].includes(t))return;document.documentElement.dataset.theme=t;try{localStorage.setItem('ys-theme',t);}catch(e){}});
run(async()=>{const res=await refresh();notice(res.code===0?'Local root bridge connected.':'Root or integrity check failed. Review diagnostics.');});
