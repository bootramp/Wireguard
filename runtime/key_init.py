#!/usr/bin/python3
"""Adopt existing WG keys; generate only on a new installation."""
import json,os,re,subprocess
from pathlib import Path
root=Path('/etc/wireguard'); root.mkdir(mode=0o700,exist_ok=True)
path=root/'private.key'; conf=root/'wg0.conf'; existing=None
if conf.exists():
 matches=re.findall(r'(?m)^PrivateKey\s*=\s*(\S+)\s*$',conf.read_text())
 if len(matches)!=1: raise SystemExit('Existing wg0.conf has no unique private key; refusing to replace it')
 existing=matches[0]
elif path.exists(): existing=path.read_text().strip()
private=existing or subprocess.check_output(['wg','genkey'],text=True).strip()
result=subprocess.run(['wg','pubkey'],input=private+'\n',text=True,capture_output=True)
if result.returncode: raise SystemExit('Existing WG key is invalid; refusing to regenerate it')
public=result.stdout.strip(); changed=not path.exists() or path.read_text().strip()!=private
if changed:
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
 with os.fdopen(fd,'w') as f: f.write(private+'\n')
path.chmod(0o600); pub=root/'public.key'
if not pub.exists() or pub.read_text().strip()!=public:
 pub.write_text(public+'\n'); pub.chmod(0o600); changed=True
print(json.dumps({'changed':changed,'public_key':public}))
