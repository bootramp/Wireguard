#!/usr/bin/python3
from pathlib import Path
import hashlib,sys
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'runtime'))
from wg_bpf import HASHES
for stem,expected in HASHES.items():
 role=stem.split('-')[0]; name='wg-'+stem+'.bpf.o'
 for p in (root/name,root/'ansible/files'/role/name):
  if hashlib.sha256(p.read_bytes()).hexdigest()!=expected: raise SystemExit('BPF checksum mismatch: '+str(p))
for p in (root/'map',root/'ansible/files/server/map',root/'ansible/files/client/map'):
 if hashlib.sha256(p.read_bytes()).hexdigest()!='7de05f93ebaef3a8c23a13c5075d27123930ef830593e7dd719e0efe7b1096a2':
  raise SystemExit('Map checksum mismatch: '+str(p))
print('All canonical BPF and map assets verified')
