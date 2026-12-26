#!/usr/bin/python3
"""Use an isolated, compatible Ansible controller without changing system Ansible."""
import hashlib,json,os,subprocess,sys,time,venv
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def branch(version):
    major,minor=version[:2]
    if major!=3 or minor<11 or minor>14:
        raise RuntimeError('Controller requires Python 3.11..3.14')
    return (2,19) if minor==11 else (2,20)
def ensure_environment():
    target=branch(sys.version_info)
    env=ROOT/'.venv'
    python=env/'bin/python'
    if env.is_symlink(): raise RuntimeError('Refusing a symlinked .venv')
    ready=False
    if python.exists():
        p=subprocess.run([str(python),'-c','import ansible.release,json,sys; print(json.dumps([list(sys.version_info[:2]),ansible.release.__version__]))'],text=True,capture_output=True)
        if p.returncode==0:
            ver,core=json.loads(p.stdout)
            ready=tuple(ver)==tuple(sys.version_info[:2]) and tuple(map(int,core.split('.')[:2]))==target
    if env.exists() and not ready:
        env.rename(ROOT/('.venv.stale-'+str(time.time_ns())))
    if not ready:
        print('Preparing isolated Ansible controller environment...',flush=True)
        venv.EnvBuilder(with_pip=False).create(env)
    requirements=ROOT/'requirements-controller.txt'
    signature=hashlib.sha256(requirements.read_bytes()).hexdigest()
    stamp=env/'wg-bpf-requirements.sha256'
    if not ready or not stamp.exists() or stamp.read_text().strip()!=signature:
        pip_command=[str(python),'-m','pip']
        if subprocess.run(pip_command+['--version'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:
            system_pip=subprocess.run([sys.executable,'-m','pip','--version'],text=True,capture_output=True)
            if system_pip.returncode==0 and tuple(map(int,system_pip.stdout.split()[1].split('.')[:2])) >= (22,3):
                pip_command=[sys.executable,'-m','pip','--python',str(python)]
            else:
                result=subprocess.run([str(python),'-m','ensurepip','--upgrade'],text=True,capture_output=True)
                if result.returncode: raise RuntimeError('Install python3-venv or python3-pip>=22.3 on the controller')
        subprocess.run(pip_command+['install','--disable-pip-version-check','--upgrade','pip','-r',str(requirements)],check=True)
        stamp.write_text(signature+'\n')
    return python
def main():
    python=ensure_environment()
    os.chdir(ROOT/'ansible')
    if Path(sys.prefix) != ROOT/'.venv':
        os.execv(str(python), [str(python), str(Path(__file__).resolve())] + sys.argv[1:])
    from ssh_bootstrap import run
    sys.exit(run(python, ROOT, sys.argv[1:]))
if __name__=='__main__':
    try: main()
    except KeyboardInterrupt:
        print('Cancelled.', file=sys.stderr); sys.exit(130)
    except Exception as e: print('Controller setup failed: '+str(e),file=sys.stderr); sys.exit(1)
