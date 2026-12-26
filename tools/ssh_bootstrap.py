#!/usr/bin/python3
"""Interactive SSH preparation; credentials live only in process memory."""
import argparse
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys


def options(arguments):
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument('-i', '--inventory', '--inventory-file', action='append')
    parser.add_argument('--non-interactive', action='store_true')
    parser.add_argument('-k', '--ask-pass', action='store_true')
    parser.add_argument('-K', '--ask-become-pass', action='store_true')
    parsed, remaining = parser.parse_known_args(arguments)
    readonly = any(x in arguments for x in ('--syntax-check', '--list-hosts', '--list-tasks',
                                           '--list-tags', '--help', '-h', '--version', '--check', '-C'))
    return parsed, remaining, readonly


def group_hosts(inventory, group, visited=None):
    visited = set() if visited is None else visited
    if group in visited:
        return set()
    visited.add(group)
    data = inventory.get(group, {})
    result = set(data.get('hosts', []))
    for child in data.get('children', []):
        result.update(group_hosts(inventory, child, visited))
    return result


def peers(inventory):
    selected = [group_hosts(inventory, role) for role in ('server', 'client')]
    if any(len(x) != 1 for x in selected) or selected[0] & selected[1]:
        raise RuntimeError('Inventory must contain exactly one distinct server and client.')
    variables = inventory.get('_meta', {}).get('hostvars', {})
    return [(role, next(iter(names)), variables.get(next(iter(names)), {}))
            for role, names in zip(('server', 'client'), selected)]



def validate_address(address):
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        labels = address.rstrip('.').split('.')
        if (len(address) > 253 or not labels or
                all(c in '0123456789.' for c in address) or
                any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label) for label in labels)):
            raise RuntimeError('Enter a valid IPv4 address or DNS hostname, without a port or URL.')
    else:
        if parsed.version != 4:
            raise RuntimeError('This package requires an IPv4 endpoint; IPv6 is not supported.')
    return address


def select_addresses(targets):
    selected = []
    for role, name, variables in targets:
        default = str(variables.get('ansible_host', name))
        address = input(f'{role.upper()} address [{default}]: ').strip() or default
        validate_address(address)
        selected.append((role, name, {**variables, 'ansible_host': address}))
    if selected[0][2]['ansible_host'].lower().rstrip('.') == selected[1][2]['ansible_host'].lower().rstrip('.'):
        raise RuntimeError('Server and client addresses must be different.')
    return selected



def choose_health():
    while True:
        answer = input('Enable handshake HTTP monitoring for Uptime Kuma? [y/N]: ').strip().lower()
        if answer in ('y', 'yes', 'true', '1', 'بله', 'آره'):
            return True
        if answer in ('', 'n', 'no', 'false', '0', 'نه', 'خیر'):
            return False
        print('Please answer yes or no.')


def choose_key():
    directory = Path.home() / '.ssh'
    candidates = [directory / name for name in ('id_ed25519', 'id_rsa', 'ansible')]
    default = next((p for p in candidates if p.is_file()), candidates[0])
    entered = input(f'SSH private key [{default}]: ').strip()
    key = Path(entered).expanduser().absolute() if entered else default
    if not key.exists():
        if key.with_name(key.name + '.pub').exists():
            raise RuntimeError('Public key exists without its private key; choose another path.')
        if not key.parent.exists():
            key.parent.mkdir(mode=0o700, parents=True)
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C',
                        'wg-ansible-controller', '-f', str(key)], check=True)
        print(f'Created SSH key: {key}')
    # Derive the public key from the selected private key, rather than trust a stale .pub.
    public = subprocess.check_output(['ssh-keygen', '-y', '-f', str(key)], text=True).strip()
    if len(public.split()) < 2:
        raise RuntimeError('Could not read the selected SSH key.')
    return key, ' '.join(public.split()[:2])


def ssh_command(account, key, password=False):
    args = ['ssh', '-o', 'IPQoS=none', '-o', 'StrictHostKeyChecking=accept-new',
            '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ConnectTimeout=15',
            '-o', 'ConnectionAttempts=1', '-o', 'ServerAliveInterval=5',
            '-o', 'ServerAliveCountMax=2', '-o', 'NumberOfPasswordPrompts=1',
            '-o', 'IdentitiesOnly=yes', '-i', str(key), '-p', str(account['port'])]
    if password:
        args += ['-o', 'PubkeyAuthentication=no', '-o',
                 'PreferredAuthentications=password,keyboard-interactive']
    else:
        args += ['-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=publickey']
    args += account.get('ssh_args', [])
    return args + [account['user'] + '@' + account['address']]


def install_command(public):
    kind, blob = public.split()[:2]
    # Public key is data, quoted separately from the fixed shell program.
    return '\n'.join([
        'set -eu', 'umask 077', 'mkdir -p "$HOME/.ssh"', 'chmod 700 "$HOME/.ssh"',
        'auth="$HOME/.ssh/authorized_keys"', 'touch "$auth"', 'chmod 600 "$auth"',
        'kind=' + shlex.quote(kind), 'blob=' + shlex.quote(blob),
        'if ! awk -v k="$kind" -v b="$blob" \'$1==k && $2==b {found=1} END {exit !found}\' "$auth"; then',
        '  printf "\\n%s %s\\n" "$kind" "$blob" >> "$auth"', 'fi',
    ])


def install_key(account, key, public, password):
    if not shutil.which('sshpass'):
        raise RuntimeError('Install sshpass on the controller to copy a key using a password.')
    if not password:
        raise RuntimeError('Passwordless SSH failed and no SSH password was supplied.')
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, (password + '\n').encode())
        os.close(write_fd)
        write_fd = None
        result = subprocess.run(['sshpass', '-d', str(read_fd)] +
                                ssh_command(account, key, password=True) + ['sh -s'],
                                input=install_command(public), text=True, capture_output=True,
                                pass_fds=(read_fd,), timeout=60)
        if result.returncode:
            raise RuntimeError('SSH key installation failed. Check password, host key and SSH access.\n' + result.stderr.strip())
    finally:
        os.close(read_fd)
        if write_fd is not None:
            os.close(write_fd)


def prepare_account(account, key, public, password, sudo_password):
    command = ssh_command(account, key)
    probe = subprocess.run(command + ['true'], capture_output=True, timeout=45)
    if probe.returncode:
        error = probe.stderr.decode(errors='replace')
        if 'REMOTE HOST IDENTIFICATION HAS CHANGED' in error or 'Host key verification failed' in error:
            raise RuntimeError('SSH host key verification failed; verify the host key before continuing.')
        install_key(account, key, public, password)
        probe = subprocess.run(command + ['true'], capture_output=True, timeout=45)
    if probe.returncode:
        raise RuntimeError('Passwordless SSH verification failed. For encrypted keys, load the key with ssh-add first.')
    if account['user'] != 'root':
        sudo_command = 'sudo -S -p \'\' -k true' if sudo_password else 'sudo -n true'
        result = subprocess.run(command + [sudo_command], input=(sudo_password + '\n').encode(),
                                capture_output=True, timeout=45)
        if result.returncode:
            raise RuntimeError('sudo verification failed for ' + account['user'] + '@' + account['address'])
    print('Verified passwordless SSH' + (' and sudo' if account['user'] != 'root' else '') +
          ': ' + account['user'] + '@' + account['address'])


def memory_inventory(accounts, key):
    import yaml
    class Literal(str):
        pass
    class Dumper(yaml.SafeDumper):
        pass
    Dumper.add_representer(Literal, lambda dumper, value: dumper.represent_scalar('!unsafe', str(value)))
    hosts = {}
    for name, account in accounts.items():
        hosts[name] = {'ansible_user': account['user'], 'ansible_ssh_user': account['user'],
                       'ansible_ssh_private_key_file': str(key), 'ansible_private_key_file': str(key),
                       'ansible_become_password': Literal(account['sudo_password']),
                       'ansible_become_pass': Literal(account['sudo_password'])}
        if 'address' in account:
            hosts[name].update(ansible_host=account['address'], ansible_ssh_host=account['address'])
        if 'port' in account:
            hosts[name].update(ansible_port=account['port'], ansible_ssh_port=account['port'])
    payload = yaml.dump({'all': {'hosts': hosts}}, Dumper=Dumper).encode()
    fd = os.memfd_create('wg-bootstrap-inventory', os.MFD_CLOEXEC)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, payload)
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise


def run(python, root, arguments):
    parsed, remaining, readonly = options(arguments)
    base = [str(python), '-m', 'ansible.cli.playbook', 'wg-bpf.yml']
    if parsed.non_interactive or readonly:
        forwarded = [x for x in arguments if x != '--non-interactive']
        return subprocess.call(base + forwarded)
    if not sys.stdin.isatty():
        raise RuntimeError('Interactive setup requires a terminal. Use --non-interactive for unattended execution.')
    inventories = parsed.inventory or [str(root / 'ansible/inventory')]
    inventory_args = [part for path in inventories for part in ('-i', path)]
    result = subprocess.run([str(python), '-m', 'ansible.cli.inventory', '--list'] + inventory_args,
                            text=True, capture_output=True, check=True)
    targets = peers(json.loads(result.stdout))
    print('Preparing SSH access from the current controller user: ' + getpass.getuser())
    print('Passwords are hidden and are not written to inventory or other disk files.')
    targets = select_addresses(targets)
    health_enabled = choose_health()
    key, public = choose_key()
    accounts = {}
    for role, name, variables in targets:
        address = str(variables.get('ansible_host', name))
        default_user = str(variables.get('ansible_user', variables.get('ansible_ssh_user', getpass.getuser())))
        user = input(f'{role.upper()} {address} - SSH username [{default_user}]: ').strip() or default_user
        if not re.fullmatch(r'[A-Za-z0-9_.@-]+', user) or not address or address.startswith('-') or any(c.isspace() for c in address):
            raise RuntimeError('Invalid SSH username or address.')
        password = getpass.getpass(f'{role.upper()} {user}@{address} - SSH password (Enter if key already works): ')
        sudo_password = ''
        if user != 'root':
            sudo_password = getpass.getpass(f'{role.upper()} - sudo password (Enter = SSH password / passwordless sudo): ') or password
        if any('\n' in x or '\r' in x or '\0' in x or len(x.encode()) > 1024 for x in (password, sudo_password)):
            raise RuntimeError('Passwords must be single-line and at most 1024 bytes.')
        port = int(variables.get('ansible_port', variables.get('ansible_ssh_port', 22)))
        if not 1 <= port <= 65535:
            raise RuntimeError('Invalid SSH port.')
        account = {'address': address, 'port': port, 'user': user, 'sudo_password': sudo_password,
                   'ssh_args': shlex.split(variables.get('ansible_ssh_common_args', '')) +
                               shlex.split(variables.get('ansible_ssh_extra_args', ''))}
        print(f'Checking {role}: {user}@{address}:{port}')
        prepare_account(account, key, public, password, sudo_password)
        accounts[name] = account
        del password, sudo_password
    fd = memory_inventory(accounts, key)
    try:
        print('Both hosts are ready. Starting Ansible...')
        health_args = ['-e', 'wg_health_enabled=' + ('true' if health_enabled else 'false')]
        return subprocess.call(base + inventory_args + ['-i', f'/proc/self/fd/{fd}'] + remaining + health_args,
                               pass_fds=(fd,))
    finally:
        os.close(fd)
