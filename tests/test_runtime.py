import importlib.util,json,struct,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'runtime'))
import wg_bpf as m
CFG={'role':'client','interface':'wg0','device':'ens192','server_address':'203.0.113.10',
 'peer_key':'test-peer','peer_tunnel_ip':'10.0.0.1','bypass_networks':['192.168.0.0/16','172.16.0.0/12'],
 'management_sources':['198.51.100.8'],'stale_seconds':180,'cooldown_seconds':300,
 'verify_seconds':30,'candidates_per_cycle':6}
def insns(b):
 off=struct.unpack_from('<Q',b,40)[0]; size,num,idx=struct.unpack_from('<HHH',b,58)
 ss=[struct.unpack_from('<IIQQQQIIQQ',b,off+i*size) for i in range(num)]
 st=ss[idx]; names=b[st[4]:st[4]+st[5]]
 for s in ss:
  if names[s[0]:].split(b'\0')[0]==b'classifier':
   return [struct.unpack_from('<BBhi',b,s[4]+i) for i in range(0,s[5],8)]
class TransportTests(unittest.TestCase):
 def test_all_49_pairs_have_udp_and_reciprocal_ports(self):
  for role in ('server','client'):
   raw=(ROOT/'ansible/files'/role/('wg-'+role+'-send.bpf.o')).read_bytes()
   rx=(ROOT/'ansible/files'/role/('wg-'+role+'-receive.bpf.o')).read_bytes()
   for s in range(6000,6007):
    for c in range(6007,6014):
     p=m.ports(s,c); a=insns(m.bpf_variant(raw,role,'send',p))
     self.assertEqual(a[123],(0xb7,0,0,p[role]))
     self.assertEqual(a[134],(0xb7,0,0,p['client' if role=='server' else 'server']))
     self.assertEqual(a[141][3],17)
     b=insns(m.bpf_variant(rx,role,'receive',p))
     for idx in ((23,28) if role=='client' else (26,29)): self.assertEqual(b[idx][3],17)
 def test_unknown_binary_rejected(self):
  with self.assertRaises(RuntimeError): m.bpf_variant(b'unknown','server','send',m.ports(6006,6013))
 def test_port_22_and_out_of_range_rejected(self):
  for a,b in ((22,6013),(6006,22),(5999,6013),(6007,6013),(6006,6006),(6006,6014)):
   with self.assertRaises(ValueError): m.ports(a,b)
 def test_atomic_config_is_private_and_persistent(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'config'; m.atomic(p,m.ports(6006,6013)); self.assertEqual(m.load(p),m.ports(6006,6013))
   self.assertEqual(p.stat().st_mode&0o777,0o600)
 def test_mismatched_runtime_cannot_commit(self):
  with tempfile.TemporaryDirectory() as t,patch.object(m,'RUN',Path(t)):
   m.atomic(Path(t)/'transport.json',m.ports(6006,6013))
   with self.assertRaises(RuntimeError): m.commit_ports(m.ports(6005,6012))
 def test_peer_cannot_run_arbitrary_commands(self):
  for cmd in ('id','sh -c whoami','set 22 6013','commit 6006 22','status extra'):
   with self.assertRaises((ValueError,RuntimeError)): m.peer({'role':'server'},cmd)
 def test_peer_rejects_client_role(self):
  with self.assertRaises(ValueError): m.peer({'role':'client'},'status')
class RecoveryTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
  for name in ('RUN','STATE'):
   self.enterContext(patch.object(m,name,Path(self.temp.name)/name))
  m.STATE.mkdir(); m.RUN.mkdir()
 def scenario(self,verdict):
  q={}
  for name,value in [('ensure',None),('ping',False),('handshake',0),('saved_ports',m.ports(6006,6013)),
                     ('configure_transport',None),('commit_ports',None),('run',''),('log',None)]:
   q[name]=self.enterContext(patch.object(m,name,return_value=value))
  q['verify']=self.enterContext(patch.object(m,'verify',side_effect=verdict))
  q['remote']=self.enterContext(patch.object(m,'remote',side_effect=lambda cfg,cmd: json.dumps(m.ports(6006,6013)) if cmd=='status' else 'ok'))
  self.enterContext(patch.object(m.random,'shuffle',return_value=None))
  return q
 def test_healthy_does_not_rotate(self):
  q=self.scenario([]); q['ping'].return_value=True; m.check(CFG); q['remote'].assert_not_called()
 def test_recent_handshake_waits(self):
  q=self.scenario([]); q['handshake'].return_value=int(time.time()); m.check(CFG); q['remote'].assert_not_called()
 def test_reset_recovers_without_port_scan(self):
  q=self.scenario([True]); m.check(CFG); q['commit_ports'].assert_called_once_with(m.ports(6006,6013))
  self.assertFalse(any(x.args[1].startswith('set ') for x in q['remote'].call_args_list))
 def test_ports_committed_on_both_ends_only_after_verification(self):
  q=self.scenario([False,True]); m.check(CFG)
  q['remote'].assert_any_call(CFG,'set 6000 6007'); q['remote'].assert_any_call(CFG,'commit 6000 6007')
  q['commit_ports'].assert_called_once_with(m.ports(6000,6007))
 def test_failed_cycles_restore_runtime_without_committing(self):
  q=self.scenario([False]*7)
  with self.assertRaises(RuntimeError): m.check(CFG)
  q['commit_ports'].assert_not_called()
  self.assertEqual(q['remote'].call_args_list[-1].args[1],'set 6006 6013')
  self.assertFalse(m.load(m.STATE/'health.json')['healthy'])
 def test_ssh_failure_does_not_create_cooldown(self):
  q=self.scenario([]); q['remote'].side_effect=RuntimeError('SSH unavailable')
  with self.assertRaises(RuntimeError): m.check(CFG)
  self.assertFalse((m.STATE/'last-attempt.json').exists())
 def test_cooldown_prevents_scan(self):
  q=self.scenario([]); m.atomic(m.STATE/'last-attempt.json',{'time':time.time()}); m.check(CFG); q['remote'].assert_not_called()
 def test_interrupted_two_host_commit_reconciles_from_server(self):
  q=self.scenario([True])
  q['remote'].side_effect=lambda cfg,cmd: json.dumps(m.ports(6005,6012)) if cmd=='status' else 'ok'
  m.check(CFG); q['commit_ports'].assert_called_once_with(m.ports(6005,6012))
 def test_routes_follow_actual_fwmark_and_main_host_routes(self):
  replies=['[{"gateway":"192.168.35.102","dev":"ens192"}]','','','0xca6d','','']
  with patch.object(m,'run',side_effect=replies) as command:
   m.routes(CFG)
  command.assert_any_call(['ip','-4','route','replace','203.0.113.10/32','table','main','via','192.168.35.102','dev','ens192'])
  for prefix in CFG['bypass_networks']:
   command.assert_any_call(['ip','-4','route','replace',prefix,'table','51821','via','192.168.35.102','dev','ens192'])
class FirewallTests(unittest.TestCase):
 def test_down_removes_only_exact_recorded_routes(self):
  with tempfile.TemporaryDirectory() as t,patch.object(m,'RUN',Path(t)),patch.object(m,'nat'),patch.object(m,'run',return_value='') as command:
   args=['ip','-4','route','replace','192.168.0.0/16','table','51821','via','192.168.35.102','dev','ens192']
   m.atomic(Path(t)/'routes.json',{'routes':[args]}); m.down(CFG)
   command.assert_any_call(['ip','-4','route','del','192.168.0.0/16','table','51821','via','192.168.35.102','dev','ens192'],check=False)
   self.assertFalse(any('flush' in x.args[0] for x in command.call_args_list))
 def test_healthy_owned_nat_is_not_recreated(self):
  from types import SimpleNamespace
  expr=[{'match':{'left':{'meta':{'key':'oifname'}},'right':'wg0'}},{'masquerade':None}]
  result=SimpleNamespace(returncode=0,stdout=json.dumps({'nftables':[{'rule':{'expr':expr}}]}))
  with patch.object(m,'run',return_value=result) as command: m.nat(CFG,True)
  self.assertEqual(command.call_count,1)
 def test_empty_owned_nat_is_repaired_without_flushing_global_rules(self):
  from types import SimpleNamespace
  result=SimpleNamespace(returncode=0,stdout='{"nftables":[]}')
  with patch.object(m,'run',side_effect=[result,'']) as command: m.nat(CFG,True)
  text=command.call_args.kwargs['data']
  self.assertIn('delete table ip wg_bpf_wg0',text)
  self.assertNotIn('flush ruleset',text)
 def test_remote_ssh_uses_pinned_key_and_noninteractive_stdin(self):
  cfg=dict(CFG,server_ssh_port=2222,recovery_user='wg-recovery')
  with patch.object(m,'run',return_value='ok') as command: m.remote(cfg,'status')
  argv=command.call_args.args[0]
  self.assertIn('-n',argv); self.assertIn('2222',argv)
  self.assertIn('StrictHostKeyChecking=yes',argv)
  self.assertIn('BatchMode=yes',argv)
  self.assertIn('IPQoS=none',argv)
class MapLifecycleTests(unittest.TestCase):
 def test_legacy_cleanup_skips_managed_and_unrelated_processes(self):
  with tempfile.TemporaryDirectory() as t:
   root=Path(t)
   for pid,command in ((123,b'/root/wg-bpf/v5/map\0'),(124,b'/usr/bin/python3\0'),(125,b'/root/wg-bpf/v5/map\0')):
    p=root/str(pid); p.mkdir(); (p/'cmdline').write_bytes(command)
   with patch.object(m,'run',return_value='123'),patch.object(m.os,'pidfd_open',return_value=99) as opened,patch.object(m.os,'close'),patch.object(m.signal,'pidfd_send_signal') as sent,patch.object(m.select,'poll') as poll:
    poll.return_value.poll.return_value=[(99,1)]
    self.assertEqual(m.retire_legacy(root),[125])
   opened.assert_called_once_with(125)
   sent.assert_called_once_with(99,m.signal.SIGTERM)
 def test_dead_map_restarts_even_when_loaded_filters_are_healthy(self):
  from types import SimpleNamespace
  with tempfile.TemporaryDirectory() as t:
   root=Path(t); pair=m.ports(6006,6013)
   for kind in ('receive','send'):
    raw=(ROOT/'ansible/files/client'/('wg-client-'+kind+'.bpf.o')).read_bytes()
    (root/('wg-client-'+kind+'.bpf.o')).write_bytes(raw)
    (root/('wg-client-'+kind+'.udp.bpf.o')).write_bytes(m.bpf_variant(raw,'client',kind,pair))
   m.atomic(root/'transport.json',pair)
   def command(args,**kwargs):
    if args[:3]==['tc','qdisc','show']: return 'qdisc clsact'
    if args[:3]==['tc','filter','show']:
     return 'wg-client-'+('receive' if 'ingress' in args else 'send')+'.udp.bpf.o'
    if args[:2]==['systemctl','is-active']: return SimpleNamespace(returncode=1)
    return ''
   with patch.object(m,'BPF',root),patch.object(m,'RUN',root),patch.object(m,'run',side_effect=command) as run,patch.object(m.socket,'socket'):
    m.configure_transport(CFG,pair)
   run.assert_any_call(['systemctl','restart','wg-bpf-map.service'])
   self.assertFalse(any(x.args[0][:3]==['tc','filter','replace'] for x in run.call_args_list))
if __name__=='__main__': unittest.main(verbosity=2)

class ManagedStartTests(unittest.TestCase):
 def test_existing_interface_is_restarted_under_the_matching_recovery_lock(self):
  from types import SimpleNamespace
  for role,filename in (('server','peer.lock'),('client','recovery.lock')):
   with self.subTest(role=role),tempfile.TemporaryDirectory() as tmp,patch.object(m,'RUN',Path(tmp)),patch.object(m,'run',return_value=SimpleNamespace(returncode=0)) as run:
    m.start({'role':role,'interface':'wg0'})
    self.assertTrue((Path(tmp)/filename).exists())
    self.assertEqual([x.args[0] for x in run.call_args_list],[['wg','show','wg0'],['wg-quick','down','wg0'],['wg-quick','up','wg0']])
 def test_missing_interface_starts_without_down(self):
  from types import SimpleNamespace
  with tempfile.TemporaryDirectory() as tmp,patch.object(m,'RUN',Path(tmp)),patch.object(m,'run',return_value=SimpleNamespace(returncode=1)) as run:
   m.start({'role':'client','interface':'wg0'})
   self.assertEqual([x.args[0] for x in run.call_args_list],[['wg','show','wg0'],['wg-quick','up','wg0']])
 def test_cleanup_failure_stops_start_and_releases_lock(self):
  from types import SimpleNamespace
  with tempfile.TemporaryDirectory() as tmp,patch.object(m,'RUN',Path(tmp)),patch.object(m,'run',side_effect=[SimpleNamespace(returncode=0),RuntimeError('down failed')]) as run:
   with self.assertRaises(RuntimeError):m.start({'role':'server','interface':'wg0'})
   self.assertEqual(run.call_count,2)
   with (Path(tmp)/'peer.lock').open('w') as lock:
    m.fcntl.flock(lock,m.fcntl.LOCK_EX|m.fcntl.LOCK_NB)
