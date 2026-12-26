#!/usr/bin/python3
"""Opt-in live lifecycle checks; touches only the managed WG interface and filters."""
import json,subprocess,sys,time,signal
sys.path.insert(0,'/usr/local/lib/wg-bpf')
import wg_bpf as m
def interrupted(signum,frame): raise InterruptedError('Live test interrupted')
for sig in (signal.SIGTERM,signal.SIGHUP,signal.SIGINT): signal.signal(sig,interrupted)
cfg=m.load(m.CONFIG)
assert cfg['role']=='client' and cfg['interface']=='wg0'
def cmd(*args,check=True,timeout=60):
 p=subprocess.run(args,text=True,capture_output=True,timeout=timeout)
 if check and p.returncode: raise RuntimeError(str(args)+': '+p.stdout+p.stderr)
 return p.stdout.strip()
def verify(): cmd('/usr/local/sbin/wg-bpf','verify',timeout=50)
def table_routes(number):
 p=subprocess.run(['ip','-j','route','show','table',str(number)],text=True,capture_output=True)
 if p.returncode and 'FIB table does not exist' in p.stderr: return []
 if p.returncode: raise RuntimeError(p.stderr)
 return json.loads(p.stdout)

assert cmd('systemctl','is-enabled','wg-auto-recover.timer')=='enabled'
assert cmd('systemctl','is-active','wg-auto-recover.timer')=='active'
original_key=cmd('wg','show','wg0','public-key')
original_ports=m.saved_ports()
results={'started_at':int(time.time())}
reserved=False
try:
 cmd('systemctl','stop','wg-auto-recover.timer','wg-auto-recover.service')
 verify()
 before=cmd('systemctl','show','-p','MainPID','--value','wg-bpf-map.service')
 cmd('systemctl','kill','--signal=SIGKILL','wg-bpf-map.service')
 for _ in range(15):
  time.sleep(1)
  after=cmd('systemctl','show','-p','MainPID','--value','wg-bpf-map.service')
  if after not in ('0',before) and cmd('systemctl','is-active','wg-bpf-map.service',check=False)=='active': break
 else: raise RuntimeError('Independent map service did not restart')
 verify(); results['map_sigkill_restarted']=True
 for direction in ('ingress','egress'):
  cmd('tc','filter','del','dev',cfg['device'],direction,'pref','49152','handle','1','bpf')
 cmd('systemctl','start','wg-auto-recover.service')
 verify(); results['missing_filters_repaired']=True
 cmd('systemctl','stop','wg-quick@wg0.service')
 assert table_routes(51820)==[], 'Test table 51820 is not empty'
 cmd('ip','route','add','blackhole','198.18.255.254/32','table','51820')
 reserved=True
 cmd('systemctl','start','wg-quick@wg0.service')
 mark=int(cmd('wg','show','wg0','fwmark'),0)
 assert mark==51821, 'Expected table 51821, got '+str(mark)
 table=json.loads(cmd('ip','-j','route','show','table',str(mark)))
 for prefix in cfg['bypass_networks']: assert any(x.get('dst')==prefix for x in table)
 verify(); results['table_51821_routes_and_traffic_verified']=True
 cmd('systemctl','stop','wg-quick@wg0.service')
 assert table_routes(51821)==[], 'Owned routes remained after shutdown'
 results['owned_routes_cleaned_after_shutdown']=True
 cmd('ip','route','del','blackhole','198.18.255.254/32','table','51820'); reserved=False
 cmd('systemctl','start','wg-quick@wg0.service'); verify()
 cmd('wg-quick','down','wg0')
 cmd('systemctl','start','wg-auto-recover.service'); verify()
 results['missing_interface_repaired_with_active_systemd_unit']=True
 try: m.remote(cfg,'id')
 except RuntimeError as e:
  assert 'Allowed commands' in str(e),str(e)
 else: raise RuntimeError('Recovery key unexpectedly allowed an unrestricted command')
 results['recovery_key_rejects_unrestricted_commands']=True
 assert cmd('wg','show','wg0','public-key')==original_key
 assert m.saved_ports()==original_ports
 assert 'wg-bpf-map.service' in cmd('systemctl','show','-p','ControlGroup','--value','wg-bpf-map.service')
 results['keys_ports_and_independent_map_cgroup_preserved']=True
finally:
 for sig in (signal.SIGTERM,signal.SIGHUP,signal.SIGINT): signal.signal(sig,signal.SIG_IGN)
 if reserved: cmd('ip','route','del','blackhole','198.18.255.254/32','table','51820',check=False)
 cmd('systemctl','start','wg-quick@wg0.service',check=False)
 cmd('/usr/local/sbin/wg-bpf','ensure')
 cmd('systemctl','enable','--now','wg-auto-recover.timer')
results['finished_at']=int(time.time())
print(json.dumps(results,sort_keys=True))
