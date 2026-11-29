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
    for name,script in {'id':'echo 0','getenforce':'echo Enforcing','dumpsys':f'cat "{self.net}"'}.items():
        p=self.bin/name;p.write_text('#!/bin/sh\n'+script+'\n');p.chmod(0o755)
    p=self.m/'control.sh';s=p.read_text().replace('PATH=/system/bin:/system/xbin',f'PATH={self.bin}:/usr/bin:/bin').replace('/data/adb/ys_hardening_state',str(self.state)).replace('/dev/.ys-hardening-lock',str(self.root/'lock')).replace('/dev/.ys-hardening-monitor',str(self.root/'monitor')).replace('/system/bin/iptables',str(self.bin/'iptables')).replace('/system/bin/ip6tables',str(self.bin/'ip6tables'))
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

class ManagerCompatibility(unittest.TestCase):
 def setUp(self):
    self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name)
    self.module=self.root/'module';self.module.mkdir()
    self.bin=self.root/'bin';self.bin.mkdir()
    self.env=dict(os.environ,MODPATH=str(self.module),PATH=str(self.bin)+':/usr/bin:/bin')
    for key in ('APATCH','KSU','MAGISK_VER','MAGISK_VER_CODE','BOOTMODE'):
        self.env.pop(key,None)
    p=self.module/'customize.sh';p.write_text((MODULE/'customize.sh').read_text().replace('/data/adb/',str(self.root)+'/adb/'))
    p=self.module/'service.sh';p.write_text((MODULE/'service.sh').read_text().replace('/system/bin/getprop',str(self.bin/'getprop')).replace('/system/bin/sh','/bin/sh').replace('-lt 300','-lt 2'))
    (self.module/'boot-completed.sh').write_text('#!/bin/sh\nprintf applied > "'+str(self.root/'boot-called')+'"\n')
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
    for flags,expected in [
        (dict(APATCH='true',MAGISK_VER_CODE='27000',BOOTMODE='true'),'apatch-family'),
        (dict(KSU='true',MAGISK_VER_CODE='25200',BOOTMODE='true'),'kernelsu-family'),
        (dict(MAGISK_VER_CODE='30000',BOOTMODE='true'),'magisk')]:
        r=self.install(**flags);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual((self.module/'manager-family').read_text().strip(),expected)
    self.assertFalse((self.root/'boot-called').exists())
 def test_unknown_and_recovery_refused(self):
    for flags in ({},{'MAGISK_VER_CODE':'bad','BOOTMODE':'true'},{'MAGISK_VER_CODE':'30000','BOOTMODE':'false'}):
        r=self.install(**flags);self.assertEqual(r.returncode,9,r.stderr)
        self.assertFalse((self.module/'manager-family').exists())
 def test_magisk_boot_adapter(self):
    self.assertEqual(self.install(MAGISK_VER_CODE='30000',BOOTMODE='true').returncode,0)
    r=self.service(YS_BOOT_COMPLETED='0');self.assertEqual(r.returncode,1);self.assertFalse((self.root/'boot-called').exists())
    self.assertIn('expired',(self.module/'boot.log').read_text())
    for marker in ('disable','remove'):
        (self.module/marker).touch();self.assertEqual(self.service(YS_BOOT_COMPLETED='1').returncode,0);self.assertFalse((self.root/'boot-called').exists());(self.module/marker).unlink()
    self.assertEqual(self.service(YS_BOOT_COMPLETED='1').returncode,0);self.assertEqual((self.root/'boot-called').read_text(),'applied')
 def test_native_boot_adapter_does_not_double_apply(self):
    for family in ('apatch-family','kernelsu-family','unknown'):
        (self.module/'manager-family').write_text(family+'\n')
        self.assertEqual(self.service(YS_BOOT_COMPLETED='1').returncode,0)
        self.assertFalse((self.root/'boot-called').exists())

if __name__=='__main__': unittest.main(verbosity=2)
