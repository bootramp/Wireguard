#!/usr/bin/python3
"""Disable only known legacy WG cron commands, preserving every other entry."""
import re,subprocess,shutil
if not shutil.which('crontab'):
 print('unchanged'); raise SystemExit(0)
p=subprocess.run(['crontab','-l'],text=True,capture_output=True)
if p.returncode not in (0,1): raise SystemExit(p.stderr)
lines=p.stdout.splitlines(); result=[]
pattern=re.compile(r'(?:/root/(?:CheckWG/)?wg-check\.sh|/root/wg-bpf/v5/(?:client|server)-reboot\.sh)')
for line in lines:
 if not line.lstrip().startswith('#') and pattern.search(line):
  line='# superseded by wg-bpf systemd: '+line
 result.append(line)
if result!=lines:
 subprocess.run(['crontab','-'],input='\n'.join(result)+'\n',text=True,check=True)
 print('changed')
else: print('unchanged')
