#!/usr/bin/python3
"""Create a portable source archive, excluding local controller environments."""
from pathlib import Path
import datetime,hashlib,os,tarfile,tempfile
ROOT=Path(__file__).resolve().parents[1]
def included(relative):
    p=Path(relative)
    return not any(x in ('.git','__pycache__') or x.startswith('.venv') for x in p.parts) and p.suffix not in ('.pyc','.log') and not p.name.startswith('inventory.before-')
def main():
    target=ROOT.parent/(ROOT.name+'-ready-'+datetime.date.today().strftime('%Y%m%d')+'.tar.gz')
    fd,name=tempfile.mkstemp(prefix='.wg-bpf-release-',dir=ROOT.parent); os.close(fd)
    try:
        with tarfile.open(name,'w:gz') as archive:
            archive.add(ROOT,arcname=ROOT.name,recursive=False)
            for p in sorted(ROOT.rglob('*')):
                rel=p.relative_to(ROOT)
                if not included(rel): continue
                if p.is_symlink(): raise RuntimeError('Unexpected source symlink: '+str(rel))
                archive.add(p,arcname=str(Path(ROOT.name)/rel),recursive=False)
        os.chmod(name,0o600)
        if os.geteuid()==0:
            owner=ROOT.stat(); os.chown(name,owner.st_uid,owner.st_gid)
        os.replace(name,target)
    finally:
        if os.path.exists(name): os.unlink(name)
    digest=hashlib.sha256(target.read_bytes()).hexdigest()
    print(str(target)+'\nSHA256: '+digest)
if __name__=='__main__': main()
