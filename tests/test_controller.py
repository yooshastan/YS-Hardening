#!/usr/bin/env python3
"""Host-side integration tests. Simulated netfilter, never touch host firewall."""
import os, subprocess, tempfile, shutil, pathlib, json, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]; MODULE=ROOT/'module'
MOCK=r'''#!/usr/bin/env python3
import pathlib,sys,os,json
b=pathlib.Path(sys.argv[0]).name
f='6' if 'ip6' in b else '4'
root=pathlib.Path(os.environ['YS_MOCK']); fp=root/('rules'+f)
lines=fp.read_text().splitlines() if fp.exists() else ['-P INPUT ACCEPT','-P OUTPUT ACCEPT','-A OUTPUT -j afwall','-A INPUT -j afwall-input']
a=sys.argv[1:]
if 'restore' in b:
    test='--test' in a
    if not test and (root/('fail'+f)).exists(): sys.exit(22)
    for line in sys.stdin.read().splitlines():
        if line.startswith(':YS_AFW_IN '):
            assert '-N YS_AFW_IN' not in lines; lines.append('-N YS_AFW_IN')
        elif line=='-F YS_AFW_IN': lines=[x for x in lines if not x.startswith('-A YS_AFW_IN ')]
        elif line.startswith('-I INPUT 1 '): lines.insert(2,'-A INPUT '+line[len('-I INPUT 1 '):])
        elif line.startswith('-D INPUT '): lines.remove('-A INPUT '+line[len('-D INPUT '):])
        elif line=='-X YS_AFW_IN': lines.remove('-N YS_AFW_IN')
        elif line.startswith('-A YS_AFW_IN '): lines.append(line)
        elif line not in ('*filter','COMMIT'): raise AssertionError(line)
    if not test: fp.write_text('\n'.join(lines)+'\n')
    sys.exit(0)
if '-S' in a:
    j=a.index('-S'); chain=a[j+1] if j+1<len(a) else None
    if chain: lines=[x for x in lines if x.startswith(('-P '+chain+' ','-A '+chain+' ')) or x=='-N '+chain]
    print('\n'.join(lines)); sys.exit(0)
if '-L' in a: print('simulated counters'); sys.exit(0)
sys.exit(3)
'''
WIFI='''Active default network: 114
  NetworkAgentInfo{network{114}  ni{WIFI CONNECTED extra: } Score(Policies : EVER_VALIDATED&IS_VALIDATED ; KeepConnected : 0) lp{{Routes: [0.0.0.0/0 -> 192.168.1.1 wlan0 mtu 0]}} nc{[ Transports: WIFI TransportInfo: <SSID: "TEST_WIFI", BSSID: 12:34:56:78:9a:bc, MAC: 02:00:00:00:00:00>]} }\n'''
CELL='Active default network: 115\n NetworkAgentInfo{network{115} ni{MOBILE[LTE] CONNECTED extra: TEST} }\n'
class Controller(unittest.TestCase):
 def setUp(self):
    self.temp=tempfile.TemporaryDirectory(); self.root=pathlib.Path(self.temp.name); self.m=self.root/'module';shutil.copytree(MODULE,self.m)
    self.bin=self.root/'bin';self.bin.mkdir();self.state=self.root/'state';self.net=self.root/'network';self.net.write_text(WIFI)
    self.env=dict(os.environ,YS_MOCK=str(self.root)); mock=self.bin/'netfilter';mock.write_text(MOCK);mock.chmod(0o755)
    for name in ('iptables','ip6tables','iptables-restore','ip6tables-restore'): (self.bin/name).symlink_to(mock)
    for name,script in {'id':'echo 0','getenforce':'echo Enforcing','getprop':'echo "${YS_BOOT_COMPLETED:-0}"','dumpsys':f'cat "{self.net}"'}.items():
        p=self.bin/name;p.write_text('#!/bin/sh\n'+script+'\n');p.chmod(0o755)
    p=self.m/'control.sh';s=p.read_text().replace('PATH=/system/bin:/system/xbin',f'PATH={self.bin}:/usr/bin:/bin').replace('/data/adb/ys_hardening_state',str(self.state)).replace('/dev/.ys-hardening-lock',str(self.root/'lock')).replace('/dev/.ys-hardening-monitor',str(self.root/'monitor')).replace('/dev/.ys-hardening-repair-count',str(self.root/'repair-count')).replace('/dev/.ys-hardening-$worker',str(self.root)+'/$worker').replace('/system/bin/getprop',str(self.bin/'getprop')).replace('/system/bin/iptables',str(self.bin/'iptables')).replace('/system/bin/ip6tables',str(self.bin/'ip6tables'))
    # Do not launch a real background daemon in host simulation.
    s=s.replace('start_monitor(){ /system/bin/sh "$MODDIR/monitor.sh" </dev/null >/dev/null 2>&1 & }','start_monitor(){ :; }');s=s.replace('start_audit(){ /system/bin/sh "$MODDIR/audit.sh" </dev/null >/dev/null 2>&1 & }','start_audit(){ :; }');p.write_text(s)
    p=self.m/'webui.sh';p.write_text(p.read_text().replace('/system/bin/sh','/bin/sh'))
 def tearDown(self):self.temp.cleanup()
 def runctl(self,*args,ok=True,script='control.sh'):
    r=subprocess.run(['/bin/sh',str(self.m/script),*args],env=self.env,text=True,capture_output=True,timeout=15)
    if ok:self.assertEqual(r.returncode,0,r.stdout+'\n'+r.stderr)
    else:self.assertNotEqual(r.returncode,0,r.stdout+'\n'+r.stderr)
    return r.stdout+r.stderr
 def rules(self,f):return [x for x in (self.root/f'rules{f}').read_text().splitlines() if x.startswith('-A YS_AFW_IN ')]
 def check(self,profile):
    for f in (4,6):self.assertEqual(self.rules(f),(MODULE/f'{profile}{f}.txt').read_text().splitlines())
    self.assertIn('integrity=pass',self.runctl('status'))
 def test_baseline_switch_and_remove(self):
    self.runctl('apply');self.check('home');self.runctl('apply');self.check('home')
    for p in ('public','cellular','home'):self.runctl('profile',p);self.check(p)
    self.runctl('stop');self.assertTrue((self.m/'disable').exists());self.assertFalse(self.rules(4));self.assertFalse(self.rules(6));self.runctl('apply',ok=False)
 def test_devices_and_scope(self):
    self.runctl('apply');self.runctl('device','add','192.168.1.20');self.runctl('device','add','fd00:0:0:0:0:0:0:20')
    self.assertIn('device6=fd00::20',self.runctl('status'));self.assertEqual(len(self.rules(4)),19);self.assertEqual(len(self.rules(6)),19)
    self.assertTrue(any('-s 192.168.1.20/32 -i wlan+' in x for x in self.rules(4)));self.assertTrue(any('-s fd00::20/128 -i wlan+' in x for x in self.rules(6)))
    self.runctl('device','add','192.168.1.20');self.assertEqual(len(self.rules(4)),19)
    for addr in ('8.8.8.8','127.0.0.1','192.168.1.1/24','192.168.1.1;id','ff02::1','::1','fd00:::1','fd00:0:0:0:0:0:0:0:1'):
        self.runctl('device','add',addr,ok=False)
    self.runctl('profile','public');self.check('public');self.runctl('profile','home');self.assertEqual(len(self.rules(4)),19)
    self.runctl('device','remove','192.168.1.20');self.runctl('device','remove','fd00::20');self.check('home')
 def test_auto_and_enrollment(self):
    self.runctl('apply');self.runctl('auto','on');self.check('public');self.runctl('network','enroll');self.check('home')
    self.net.write_text(WIFI.replace('12:34:56:78:9a:bc','12:34:56:78:9a:bd'));self.runctl('auto-tick');self.check('public')
    self.net.write_text(CELL);self.runctl('auto-tick');self.check('cellular');self.net.write_text(WIFI);self.runctl('auto-tick');self.check('home')
    self.net.write_text(WIFI.replace('&IS_VALIDATED',''));self.runctl('auto-tick');self.check('public');self.runctl('auto','off');self.check('public')
 def test_network_type_and_fingerprint_regression(self):
    import hashlib
    # A large connectivity dump must stay in a file, and the SSID may contain a pipe.
    self.net.write_text('unrelated diagnostic line\n'*10000+WIFI.replace('TEST_WIFI','TEST|WIFI'))
    self.runctl('apply');self.runctl('auto','on');out=self.runctl('status')
    self.assertIn('detected=wifi\n',out);self.assertIn('fingerprint_available=yes\n',out);self.assertIn('target=public\n',out)
    self.runctl('network','enroll');self.check('home')
    expected=hashlib.sha256(b'"TEST|WIFI", BSSID: 12:34:56:78:9a:bc|192.168.1.1').hexdigest()
    self.assertIn('network='+expected+'\n',(self.state/'config').read_text())
    self.net.write_text(WIFI.replace('&IS_VALIDATED',''));self.runctl('auto-tick');out=self.runctl('status');self.assertIn('detected=wifi\n',out);self.assertIn('fingerprint_available=no\n',out);self.check('public')
    self.net.write_text(CELL);self.runctl('auto-tick');self.assertIn('detected=cellular\n',self.runctl('status'));self.check('cellular')
    self.net.write_text('');self.runctl('auto-tick');self.assertIn('detected=unknown\n',self.runctl('status'));self.check('public')
    (self.bin/'dumpsys').write_text('#!/bin/sh\nexit 1\n');self.assertIn('detected=unknown\n',self.runctl('status'));self.check('public')
 def test_partial_and_mismatch(self):
    self.runctl('apply');(self.root/'fail6').touch();self.runctl('profile','public',ok=False)
    self.assertTrue((self.state/'pending').exists());self.assertEqual(len(self.rules(4)),19);self.assertEqual(len(self.rules(6)),17)
    (self.root/'fail6').unlink();self.runctl('apply');self.check('home');self.assertFalse((self.state/'pending').exists())
    p=self.root/'rules4';p.write_text(p.read_text()+'-A INPUT -i wlan+ -j YS_AFW_IN\n');old=p.read_bytes();self.runctl('profile','public',ok=False);self.assertEqual(p.read_bytes(),old)
 def test_webui_restricts_arguments(self):
    self.runctl('status',script='webui.sh');self.runctl('device','add','192.168.1.1;id',ok=False,script='webui.sh');self.runctl('bad',ok=False,script='webui.sh')
 def test_audit_and_backup(self):
    self.runctl('apply');self.runctl('watch','on',script='webui.sh');self.assertTrue((self.state/'watch-enabled').exists())
    self.runctl('audit-check');self.assertIn('audit_result=pass',self.runctl('status'))
    self.runctl('backup');self.runctl('profile','public');self.check('public');self.runctl('restore-config');self.check('home')
    p=self.root/'rules4';p.write_text(p.read_text()+'-A INPUT -i wlan+ -j YS_AFW_IN\n');old=p.read_bytes()
    self.runctl('audit-check',ok=False);self.assertIn('audit_result=attention',(self.state/'audit-result').read_text());self.assertEqual(old,p.read_bytes())
    self.runctl('watch','off');self.assertFalse((self.state/'watch-enabled').exists())
 def test_backup_partial_recovery(self):
    self.runctl('apply');self.runctl('backup');self.runctl('profile','public');(self.root/'fail6').touch();self.runctl('restore-config',ok=False)
    (self.root/'fail6').unlink();self.runctl('apply');self.check('public');self.runctl('restore-config');self.check('home')
 def test_baseline_preserved(self):
    self.runctl('apply');self.check('home')
 def test_multiple_networks_and_forget(self):
    self.runctl('apply');self.runctl('auto','on');self.runctl('network','enroll');self.check('home')
    other=WIFI.replace('12:34:56:78:9a:bc','12:34:56:78:9a:bd');self.net.write_text(other);self.runctl('auto-tick');self.check('public');self.runctl('network','enroll');self.check('home')
    self.assertIn('network_count=2',self.runctl('status'));self.net.write_text(WIFI);self.runctl('auto-tick');self.check('home')
    self.runctl('network','forget');self.check('public');self.net.write_text(other);self.runctl('auto-tick');self.check('home');self.runctl('network','clear');self.check('public')
 def test_service_scope_and_deny_priority(self):
    self.runctl('apply');self.runctl('service','add','192.168.1.20','tcp','8080',ok=False);self.runctl('device','add','192.168.1.20');self.runctl('device','add','fd00::20');self.runctl('service','add','192.168.1.20','tcp','8080',script='webui.sh');self.runctl('service','add','fd00::20','udp','9999')
    self.runctl('policy','add','home','wlan','tcp','8080');r=self.rules(4);deny=next(i for i,x in enumerate(r) if '--dport 8080' in x and x.endswith('DROP'));grant=next(i for i,x in enumerate(r) if '--dport 8080' in x and x.endswith('RETURN'));self.assertLess(deny,grant)
    self.assertTrue(any('-s fd00::20/128 -i wlan+' in x and '--dport 9999' in x for x in self.rules(6)));self.assertIn('integrity=pass',self.runctl('status'))
    self.runctl('policy','add','public','eth','udp','9999');self.runctl('profile','public');self.assertTrue(any('-i eth+' in x and '--dport 9999' in x and x.endswith('DROP') for x in self.rules(4)));self.assertFalse(any('--dport 8080' in x for x in self.rules(4)))
    self.runctl('profile','home');self.runctl('device','remove','192.168.1.20');self.assertFalse(any('--dport 8080' in x and x.endswith('RETURN') for x in self.rules(4)))
    self.runctl('policy','remove','home','wlan','tcp','8080');self.runctl('device','remove','fd00::20');self.check('home')
 def test_invalid_service_policy(self):
    self.runctl('apply');old=self.rules(4)
    for args in [('policy','add','home','wlan','udp','68'),('policy','add','home','all','tcp','8080'),('policy','add','home','wlan','tcp','65536'),('policy','add','home','wlan','tcp','08080'),('policy','add','home','wlan','udp','8080;id'),('service','add','192.168.1.20','tcp','8080')]:self.runctl(*args,ok=False,script='webui.sh')
    self.assertEqual(old,self.rules(4));self.check('home')
 def drop_hook(self,f=4):
    p=self.root/f'rules{f}';p.write_text(p.read_text().replace('-A INPUT -i wlan+ -j YS_AFW_IN\n',''))
 def test_missing_hook_budget_and_refusal(self):
    self.runctl('apply');self.drop_hook();self.assertIn('missing4=1',self.runctl('status'));self.assertIn('integrity=attention',self.runctl('status'));self.runctl('repair-tick');self.assertIn('missing4=1',self.runctl('status'))
    self.runctl('repair','on',ok=False);self.runctl('watch','on');self.runctl('repair','on')
    for i in range(3):
        self.runctl('repair-tick');self.check('home');self.drop_hook()
    self.runctl('repair-tick',ok=False);self.assertIn('missing4=1',self.runctl('status'));self.runctl('apply');self.check('home')
    p=self.root/'rules4';p.write_text(p.read_text()+'-A INPUT -i wlan+ -j YS_AFW_IN\n');old=p.read_bytes();self.runctl('repair-tick',ok=False);self.assertEqual(p.read_bytes(),old)
 def test_missing_chain_and_partial_stop(self):
    self.runctl('apply');self.runctl('watch','on');self.runctl('repair','on');p=self.root/'rules4';p.write_text('\n'.join(x for x in p.read_text().splitlines() if 'YS_AFW_IN' not in x)+'\n');self.runctl('repair-tick');self.check('home');self.drop_hook();self.runctl('stop');self.assertFalse(self.rules(4));self.assertFalse(self.rules(6))
 def test_earlier_boot_profile_and_reconcile(self):
    self.runctl('apply');self.runctl('early-apply');self.check('home');self.runctl('early','on');self.runctl('early-apply');self.assertEqual(self.rules(4),(MODULE/'cellular4.txt').read_text().splitlines());self.assertIn('profile=home',self.runctl('status'));self.runctl('apply');self.check('home');self.env['YS_BOOT_COMPLETED']='1';self.runctl('early-apply',ok=False);self.check('home')
 def test_policy_backup_partial_and_order_observation(self):
    self.runctl('apply');self.runctl('policy','add','home','wlan','udp','9999');self.runctl('backup');self.runctl('policy','remove','home','wlan','udp','9999');self.check('home');(self.root/'fail6').touch();self.runctl('restore-config',ok=False);(self.root/'fail6').unlink();self.runctl('apply');self.check('home');self.runctl('restore-config');self.assertIn('deny=home,wlan,udp,9999',self.runctl('status'))
    p=self.root/'rules4';lines=p.read_text().splitlines();lines.insert(2,'-A INPUT -j afwall-input');p.write_text('\n'.join(lines)+'\n');self.assertRegex(self.runctl('status'),r'preceding4=[1-9]');self.runctl('apply');self.assertEqual(p.read_text().splitlines(),lines)

 def test_local_evidence_no_policy_mutation(self):
    self.runctl('apply');self.runctl('device','add','192.168.1.20')
    self.runctl('service','add','192.168.1.20','tcp','8080')
    before=[(self.root/f'rules{f}').read_bytes() for f in (4,6)]
    state={p.name:p.read_bytes() for p in self.state.iterdir() if p.is_file()}
    out=self.runctl('evidence',script='webui.sh')
    for line in ('schema=ys-local-evidence-2','core=not-connected','packet_behavior=not-tested','ipv4=match','ipv6=match','structural_result=match'):
        self.assertIn(line+'\n',out)
    for secret in ('192.168.1.20','8080','YS_AFW_IN','device4=','grant4='):
        self.assertNotIn(secret,out)
    self.assertEqual(before,[(self.root/f'rules{f}').read_bytes() for f in (4,6)])
    self.assertEqual(state,{p.name:p.read_bytes() for p in self.state.iterdir() if p.is_file()})
    self.runctl('evidence','unexpected',script='webui.sh',ok=False)
 def test_local_evidence_partial_and_unknown(self):
    self.runctl('apply');self.drop_hook(4)
    out=self.runctl('evidence');self.assertIn('ipv4=missing-hooks\n',out);self.assertIn('ipv6=match\n',out);self.assertIn('structural_result=attention\n',out)
    p=self.root/'rules6';p.write_text(p.read_text()+'-A INPUT -i wlan+ -j YS_AFW_IN\n');old=p.read_bytes()
    out=self.runctl('evidence');self.assertIn('ipv6=unknown\n',out);self.assertIn('structural_result=attention\n',out);self.assertEqual(old,p.read_bytes())
 def test_local_evidence_placement_and_disable(self):
    self.runctl('apply');p=self.root/'rules4';lines=p.read_text().splitlines();lines.insert(2,'-A INPUT -j afwall-input');p.write_text('\n'.join(lines)+'\n')
    out=self.runctl('evidence');self.assertIn('placement4=afwall-before\n',out);self.assertIn('structural_result=attention\n',out)
    self.runctl('stop');out=self.runctl('evidence');self.assertIn('enabled=no\n',out);self.assertIn('ipv4=absent\n',out);self.assertIn('structural_result=attention\n',out)
 def test_evidence_no_initial_config(self):
    self.runctl('evidence',ok=False);self.assertFalse((self.state/'config').exists())

 def test_placement_unknown_and_afwall_not_enforcement(self):
    self.runctl('apply')
    p=self.root/'rules4';lines=p.read_text().splitlines();lines.insert(2,'-A INPUT -j afwall-input');p.write_text('\n'.join(lines)+'\n')
    out=self.runctl('evidence');self.assertIn('placement4=afwall-before\n',out);self.assertIn('structural_result=attention\n',out);self.assertIn('packet_behavior=not-tested\n',out)
    lines.insert(2,'-A INPUT -j ACCEPT');p.write_text('\n'.join(lines)+'\n')
    out=self.runctl('evidence');self.assertIn('placement4=preceding-rules\n',out);self.assertIn('structural_result=attention\n',out)
 def test_fast_audit_matches_status_without_mutation(self):
    self.runctl('apply');self.runctl('device','add','192.168.1.20')
    before=[(self.root/f'rules{f}').read_bytes() for f in (4,6)]
    out=self.runctl('audit-check');self.assertIn('integrity=pass',out);self.assertNotIn('device4=',out)
    self.assertEqual(before,[(self.root/f'rules{f}').read_bytes() for f in (4,6)])
    self.drop_hook(6);self.assertIn('integrity=attention',self.runctl('audit-check'));self.assertIn('integrity=attention',self.runctl('status'))
 def test_worker_metrics_counts_and_elapsed(self):
    lock=self.root/'metrics';lock.mkdir()
    command='. "$1"; uptime_s(){ printf "10\\n"; }; heartbeat; metric_begin; uptime_s(){ printf "12\\n"; }; metric_end 75; metric_begin; metric_end 1; metric_begin; metric_end 0'
    env=dict(self.env,LOCK=str(lock))
    subprocess.run(['/bin/sh','-c',command,'metrics',str(self.m/'worker-metrics.sh')],env=env,check=True)
    self.assertEqual((lock/'heartbeat-uptime').read_text(),'10\n')
    self.assertEqual((lock/'metrics').read_text(),'3 1 1 2\n')

 def test_audit_invalid_config_invalidates_old_pass(self):
    self.runctl('apply');self.runctl('audit-check')
    self.assertIn('audit_result=pass',(self.state/'audit-result').read_text())
    (self.state/'config').write_text('invalid\n')
    self.runctl('audit-check',ok=False)
    self.assertIn('audit_result=attention',(self.state/'audit-result').read_text())

class ManagerCompatibility(unittest.TestCase):
 def setUp(self):
    self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name)
    self.module=self.root/'module';self.module.mkdir();self.bin=self.root/'bin';self.bin.mkdir()
    self.state=self.root/'adb'/'ys_hardening_state';self.state.mkdir(parents=True)
    self.env=dict(os.environ,MODPATH=str(self.module),PATH=str(self.bin)+':/usr/bin:/bin')
    for key in ('APATCH','KSU','MAGISK_VER','MAGISK_VER_CODE','BOOTMODE'):self.env.pop(key,None)
    p=self.module/'customize.sh';p.write_text((MODULE/'customize.sh').read_text().replace('/data/adb/',str(self.root)+'/adb/'))
    p=self.module/'service.sh';p.write_text((MODULE/'service.sh').read_text().replace('/data/adb/ys_hardening_state',str(self.state)).replace('/system/bin/getprop',str(self.bin/'getprop')).replace('/system/bin/sh','/bin/sh').replace('-lt 300','-lt 2'))
    p=self.module/'boot-completed.sh';p.write_text('#!/bin/sh\nprintf applied > "'+str(self.root/'boot-called')+'"\n')
    p=self.module/'control.sh';p.write_text('#!/bin/sh\nprintf "%s\\n" "$1" > "'+str(self.root/'early-called')+'"\n')
    for name,script in {'getprop':'echo "${YS_BOOT_COMPLETED:-0}"','sleep':':'}.items():
        p=self.bin/name;p.write_text('#!/bin/sh\n'+script+'\n');p.chmod(0o755)
 def tearDown(self):self.temp.cleanup()
 def install(self,**flags):
    env=dict(self.env,**flags)
    cmd='abort(){ echo "$*" >&2; exit 9; }; ui_print(){ :; }; set_perm(){ :; }; set_perm_recursive(){ :; }; . "$MODPATH/customize.sh"'
    return subprocess.run(['/bin/sh','-c',cmd],env=env,capture_output=True,text=True,timeout=5)
 def service(self,**flags):
    return subprocess.run(['/bin/sh',str(self.module/'service.sh')],env=dict(self.env,**flags),capture_output=True,text=True,timeout=5)
 def test_installer_family_precedence(self):
    for flags,expected in [(dict(APATCH='true',MAGISK_VER_CODE='27000',BOOTMODE='true'),'apatch-family'),(dict(KSU='true',MAGISK_VER_CODE='25200',BOOTMODE='true'),'kernelsu-family'),(dict(MAGISK_VER_CODE='30000',BOOTMODE='true'),'magisk')]:
        r=self.install(**flags);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual((self.module/'manager-family').read_text().strip(),expected)
    self.assertFalse((self.root/'boot-called').exists())
 def test_unknown_and_recovery_refused(self):
    for flags in ({},{'MAGISK_VER_CODE':'bad','BOOTMODE':'true'},{'MAGISK_VER_CODE':'30000','BOOTMODE':'false'}):
        r=self.install(**flags);self.assertEqual(r.returncode,9,r.stderr);self.assertFalse((self.module/'manager-family').exists())
 def test_magisk_boot_adapter(self):
    self.assertEqual(self.install(MAGISK_VER_CODE='30000',BOOTMODE='true').returncode,0)
    r=self.service(YS_BOOT_COMPLETED='0');self.assertEqual(r.returncode,1);self.assertFalse((self.root/'boot-called').exists());self.assertIn('expired',(self.module/'boot.log').read_text())
    for marker in ('disable','remove'):
        (self.module/marker).touch();self.assertEqual(self.service(YS_BOOT_COMPLETED='1').returncode,0);self.assertFalse((self.root/'boot-called').exists());(self.module/marker).unlink()
    self.assertEqual(self.service(YS_BOOT_COMPLETED='1').returncode,0);self.assertEqual((self.root/'boot-called').read_text(),'applied')
 def test_native_boot_adapter_does_not_double_apply(self):
    for family in ('apatch-family','kernelsu-family','unknown'):
        (self.module/'manager-family').write_text(family+'\n');self.assertEqual(self.service(YS_BOOT_COMPLETED='1').returncode,0);self.assertFalse((self.root/'boot-called').exists());self.assertFalse((self.root/'early-called').exists())
 def test_native_early_opt_in_and_disable(self):
    (self.module/'manager-family').write_text('apatch-family\n');self.assertEqual(self.service(YS_BOOT_COMPLETED='0').returncode,0);self.assertFalse((self.root/'early-called').exists())
    (self.state/'early-enabled').touch();self.assertEqual(self.service(YS_BOOT_COMPLETED='1').returncode,0);self.assertFalse((self.root/'early-called').exists())
    (self.module/'disable').touch();self.assertEqual(self.service(YS_BOOT_COMPLETED='0').returncode,0);self.assertFalse((self.root/'early-called').exists());(self.module/'disable').unlink()
    self.assertEqual(self.service(YS_BOOT_COMPLETED='0').returncode,0);self.assertEqual((self.root/'early-called').read_text().strip(),'early-apply');self.assertIn('early_result=attempt-completed',(self.state/'early-result').read_text());self.assertFalse((self.root/'boot-called').exists())
 def test_boot_callback_retries_only_busy(self):
    p=self.module/'boot-completed.sh';p.write_text((MODULE/'boot-completed.sh').read_text().replace('/system/bin/sh','/bin/sh').replace('-lt 30','-lt 3'))
    p=self.module/'control.sh';p.write_text('#!/bin/sh\nif [ ! -e "'+str(self.root/'once')+'" ]; then touch "'+str(self.root/'once')+'"; exit 75; fi\nexit 0\n')
    self.assertEqual(subprocess.run(['/bin/sh',str(self.module/'boot-completed.sh')],env=self.env,timeout=5).returncode,0)
    p.write_text('#!/bin/sh\nexit 1\n');self.assertEqual(subprocess.run(['/bin/sh',str(self.module/'boot-completed.sh')],env=self.env,timeout=5).returncode,1)


class QualificationCollector(unittest.TestCase):
 def setUp(self):
    import importlib.util
    spec=importlib.util.spec_from_file_location("qualify_beta2",ROOT/"tools"/"qualify_beta2.py")
    self.q=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.q)
 def test_qualification_allowlist(self):
    values,bad=self.q.select_fields("version=2.3.0-beta2\nmode=auto\ndevice4=192.168.1.2\nmode=manual\n",self.q.STATUS)
    self.assertEqual(values,{"version":"2.3.0-beta2"});self.assertEqual(bad,["mode"])
 def test_qualification_evidence_not_packet_proof(self):
    fields=dict(schema="ys-local-evidence-2",source="local-controller",core="not-connected",packet_behavior="not-tested",enabled="yes",pending="no",ipv4="match",ipv6="match",placement4="afwall-before",placement6="afwall-before",start_uptime_s="10",end_uptime_s="13",structural_result="attention",coverage="owned-rules-only",placement_does_not_prove_traversal="yes")
    self.assertTrue(self.q.evidence_ok(fields));fields["placement6"]="preceding-rules";self.assertFalse(self.q.evidence_ok(fields));fields["placement6"]="afwall-before";fields["end_uptime_s"]="41";self.assertFalse(self.q.evidence_ok(fields))
 def test_qualification_worker_delta(self):
    before=dict(monitor_attempts="10",monitor_busy="2",monitor_errors="0",monitor_elapsed_s="15")
    after=dict(monitor_attempts="12",monitor_busy="3",monitor_errors="0",monitor_elapsed_s="18")
    self.assertEqual(self.q.worker_delta(before,after,"monitor"),dict(attempts=2,busy=1,errors=0,elapsed_s=3))
    self.assertIsNone(self.q.worker_delta(after,before,"monitor"))


class ReleaseQualification(unittest.TestCase):
 def test_rc_worker_epoch_and_device_timing(self):
    import importlib.util
    spec=importlib.util.spec_from_file_location("qualify_rc1",ROOT/"tools"/"qualify_rc1.py")
    q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
    self.assertEqual(q.device_elapsed(dict(device_start="10.12",device_end="12.90")),2.78)
    self.assertIsNone(q.device_elapsed(dict(device_start="12.90",device_end="10.12")))
    self.assertIsNone(q.device_elapsed({}))
    a=dict(monitor_epoch="one",monitor_attempts="10",monitor_busy="1",monitor_errors="0",monitor_elapsed_s="20")
    b=dict(a,monitor_attempts="11",monitor_elapsed_s="22")
    self.assertEqual(q.worker_delta(a,b,"monitor"),dict(attempts=1,busy=0,errors=0,elapsed_s=2))
    b["monitor_epoch"]="two";self.assertIsNone(q.worker_delta(a,b,"monitor"))
 def test_rc_collector_version(self):
    import importlib.util
    spec=importlib.util.spec_from_file_location("qualify_rc1",ROOT/"tools"/"qualify_rc1.py")
    q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
    self.assertEqual(q.select_fields("version=2.3.0-rc1\n",q.STATUS)[0],{"version":"2.3.0-rc1"})
    self.assertEqual(q.select_fields("version=2.3.0-beta2\n",q.STATUS)[1],["version"])


class FinalWebUI(unittest.TestCase):
 def test_five_tabs_and_advanced_controls_preserved(self):
    from html.parser import HTMLParser
    class Markup(HTMLParser):
        def __init__(self):
            super().__init__();self.ids=[];self.pages=[];self.controls={};self.in_advanced=False
        def handle_starttag(self,tag,attrs):
            attrs=dict(attrs)
            if 'id' in attrs:self.ids.append(attrs['id'])
            if 'data-page' in attrs:self.pages.append(attrs['data-page'])
            if attrs.get('id')=='advancedFirewall':self.in_advanced=True
            if self.in_advanced and 'id' in attrs:self.controls[attrs['id']]=attrs
        def handle_endtag(self,tag):
            if tag=='article' and self.in_advanced:self.in_advanced=False
    html=(MODULE/'webroot'/'index.html').read_text()
    p=Markup();p.feed(html)
    self.assertEqual(p.pages,['status','profiles','devices','activity','settings'])
    self.assertEqual(len(p.ids),len(set(p.ids)))
    self.assertNotIn('policies',p.ids)
    self.assertTrue({'policyProfile','policyIface','policyProto','policyPort','policyAdd','policyList','grantAddress','grantProto','grantPort','grantAdd','grantList','policySummary'}<=p.controls.keys())
    for id in ('policyPort','grantPort'):
        self.assertEqual(p.controls[id]['min'],'1024');self.assertEqual(p.controls[id]['max'],'65535')
    self.assertIn('<article id="advancedFirewall"><details>',html)
    self.assertIn('Default protection works without custom policies.',html)
    self.assertLess(html.index('<section id="settings"'),html.index('id="advancedFirewall"'))
 def test_rc2_collector_version(self):
    import importlib.util
    spec=importlib.util.spec_from_file_location("qualify_rc2",ROOT/"tools"/"qualify_rc2.py")
    q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
    self.assertEqual(q.select_fields("version=2.3.0-rc2\n",q.STATUS)[0],{"version":"2.3.0-rc2"})
    self.assertEqual(q.select_fields("version=2.3.0-rc1\n",q.STATUS)[1],["version"])


class StablePackaging(unittest.TestCase):
 def test_stable_version_consistency(self):
    import importlib.util
    props=dict(line.split('=',1) for line in (MODULE/'module.prop').read_text().splitlines() if '=' in line)
    self.assertEqual((props['version'],props['versionCode']),('2.3.0','23100'))
    self.assertIn("version=2.3.0'",(MODULE/'control.sh').read_text())
    self.assertIn("YS-Hardening-v2.3.0.zip",(ROOT/'tools'/'build.py').read_text())
    spec=importlib.util.spec_from_file_location("qualify_stable",ROOT/"tools"/"qualify_stable.py")
    q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
    self.assertEqual(q.select_fields("version=2.3.0\n",q.STATUS)[0],{"version":"2.3.0"})
    self.assertEqual(q.select_fields("version=2.3.0-rc2\n",q.STATUS)[1],["version"])

if __name__=='__main__': unittest.main(verbosity=2)
