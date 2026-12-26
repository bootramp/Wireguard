#!/usr/bin/python3
"""One-time normalization of legacy copies; retains originals under legacy/."""
from pathlib import Path
import shutil
root=Path(__file__).resolve().parents[1]
legacy=root/'legacy'; legacy.mkdir(exist_ok=True)
old=root/'ansible/wg-bpf.yml.backup'
if old.exists():
 dst=legacy/'ansible/wg-bpf.yml.backup'; dst.parent.mkdir(parents=True,exist_ok=True); old.replace(dst)
for role in ('server','client'):
 for kind in ('receive','send'):
  name='wg-'+role+'-'+kind+'.bpf.o'
  shutil.copy2(root/'ansible/files'/role/name,root/name)
shutil.copy2(root/'ansible/files/client/map',root/'map')
for name in ('clean.yml','add-peer.yml','startup.yml','build.yml'):
 src=root/'ansible/roles/wg-bpf/tasks'/name; dst=legacy/'ansible-tasks'/name
 if src.exists():
  dst.parent.mkdir(exist_ok=True); src.replace(dst)
for folder in (root/'scripts',root/'ansible/files/client',root/'ansible/files/server'):
 for p in folder.glob('*.sh'):
  rel=p.relative_to(root); dst=legacy/rel
  if not dst.exists():
   dst.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(p,dst)
  if 'postup' in p.name: command='exec /usr/local/sbin/wg-bpf up'
  elif 'postdown' in p.name: command='exec /usr/local/sbin/wg-bpf down'
  elif 'reboot' in p.name: command='exec systemctl start wg-quick@wg0.service'
  else: command='echo "Use the complete Ansible package: update inventory and run ./run.sh on the controller." >&2\nexit 2'
  p.write_text('#!/bin/sh\n# Managed compatibility wrapper; legacy implementation is archived.\nset -eu\n'+command+'\n')
  p.chmod(0o755)
make=root/'Makefile'
if not (legacy/'Makefile.original').exists(): shutil.copy2(make,legacy/'Makefile.original')
make.write_text('PYTHON ?= python3\n.PHONY: all check test syntax assets\nall: check\ncheck: assets test syntax\nassets:\n\t$(PYTHON) tools/validate_assets.py\ntest:\n\t$(PYTHON) -m unittest discover -s tests -v\nsyntax:\n\tcd ansible && ansible-playbook -i ../tests/inventory.syntax --syntax-check wg-bpf.yml\n')
print('Normalized canonical binaries and archived legacy entry points.')
