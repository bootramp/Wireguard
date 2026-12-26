#!/usr/bin/python3
"""Managed WireGuard/BPF lifecycle and coordinated, fail-safe UDP recovery.

The WG socket stays on port 3. Only the outer, reciprocal UDP ports rotate.
All subprocesses use argv, never a shell. No login passwords are stored here.
"""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import random
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import network_routes

CONFIG = Path('/etc/wireguard/wg-bpf.json')
PORT_CONFIG = Path('/etc/wireguard/bpf-udp.json')
STATE = Path('/var/lib/wg-bpf')
RUN = Path('/run/wg-bpf')
BPF = Path('/root/wg-bpf/v5')
HASHES = {
    'client-receive': '4a7d30e33497cd7547006851c334955aa9c99aeba421eb107c8f98171f6a0700',
    'client-send': '8c9b3cae43aaceb5594791f6936199ed6a81bed3707d942dfd2460fc3dc0ad82',
    'server-receive': 'ecd10317a67d53c8162013c3ce1fd8e6d0b9146f85645f326ccbce4ed754b375',
    'server-send': '9e7059365c5b03c21e2e7156980693e496564fde4f32caa3454b41f614a74713',
}


def log(message):
    print(time.strftime('%Y-%m-%d %H:%M:%S ') + message, flush=True)


def run(args, timeout=25, check=True, data=None):
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f'{args[0]} failed ({p.returncode}): {p.stderr.strip()}')
    return p.stdout.strip() if check else p


def atomic(path, value):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.wg-bpf-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(value, f, sort_keys=True)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.chmod(name, 0o600)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def load(path):
    return json.loads(Path(path).read_text())


def ports(server, client):
    s, c = int(server), int(client)
    if s not in range(6000, 6007) or c not in range(6007, 6014):
        raise ValueError('Outer ports must be server 6000..6006, client 6007..6013; port 22 is forbidden')
    return {'server': s, 'client': c}


def saved_ports():
    p = load(PORT_CONFIG)
    return ports(p['server'], p['client'])


def bpf_variant(original, role, kind, pair):
    stem = role + '-' + kind
    if hashlib.sha256(original).hexdigest() != HASHES[stem]:
        raise RuntimeError('Unrecognized original BPF binary: ' + stem)
    b = bytearray(original)
    shoff = struct.unpack_from('<Q', b, 40)[0]
    size, count, names_idx = struct.unpack_from('<HHH', b, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + i * size) for i in range(count)]
    st = sections[names_idx]
    names = b[st[4]:st[4] + st[5]]
    protocol_count = port_count = 0
    for section in sections:
        if names[section[0]:].split(b'\0')[0] != b'classifier':
            continue
        for offset in range(0, section[5], 8):
            at = section[4] + offset
            op, reg, jump, value = struct.unpack_from('<BBhi', b, at)
            if value == 116:
                if op not in (0xb7, 0x25):
                    raise RuntimeError('Unexpected BPF protocol instruction')
                struct.pack_into('<i', b, at + 4, 17)
                protocol_count += 1
            elif kind == 'send' and value in (6007, 6000):
                if op != (0x07 if value == 6007 else 0x47):
                    raise RuntimeError('Unexpected BPF port instruction')
                dest = 'server' if role == 'client' else 'client'
                value = pair[role if value == 6007 else dest]
                struct.pack_into('<BBhi', b, at, 0xb7, reg, jump, value)
                port_count += 1
            elif kind == 'receive' and role == 'client' and value in (6006, 6007):
                struct.pack_into('<i', b, at + 4, 6013 if value == 6006 else 6000)
                port_count += 1
    if protocol_count != (2 if kind == 'receive' else 1):
        raise RuntimeError('Unexpected BPF protocol patch count')
    if port_count != (2 if kind == 'send' or role == 'client' else 0):
        raise RuntimeError('Unexpected BPF port patch count')
    return bytes(b)


def configure_transport(cfg, pair, force=False):
    # These are reserved outer UDP ports; don't take traffic from a bound service.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(('0.0.0.0', pair[cfg['role']]))
    RUN.mkdir(mode=0o700, exist_ok=True)
    with (RUN / 'transport.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        changed = False
        for kind in ('receive', 'send'):
            stem = 'wg-' + cfg['role'] + '-' + kind
            data = bpf_variant((BPF / (stem + '.bpf.o')).read_bytes(), cfg['role'], kind, pair)
            target = BPF / (stem + '.udp.bpf.o')
            if not target.exists() or target.read_bytes() != data:
                target.write_bytes(data)
                changed = True
        state = RUN / 'transport.json'
        if not state.exists() or load(state) != pair:
            changed = True
        dev = cfg['device']
        if 'clsact' not in run(['tc', 'qdisc', 'show', 'dev', dev]):
            run(['tc', 'qdisc', 'add', 'dev', dev, 'clsact'])
            changed = True
        for direction, kind in (('ingress', 'receive'), ('egress', 'send')):
            filters = run(['tc', 'filter', 'show', 'dev', dev, direction, 'pref', '49152'])
            expected = 'wg-' + cfg['role'] + '-' + kind + '.udp.bpf.o'
            if filters and 'wg-' not in filters:
                raise RuntimeError('tc priority 49152 is owned by another application')
            if expected not in filters:
                changed = True
        if force or changed:
            for direction, kind in (('ingress', 'receive'), ('egress', 'send')):
                run(['tc', 'filter', 'replace', 'dev', dev, direction, 'pref', '49152',
                     'handle', '1', 'bpf', 'da', 'obj',
                     str(BPF / ('wg-' + cfg['role'] + '-' + kind + '.udp.bpf.o')), 'sec', 'classifier'])
            run(['systemctl', 'restart', 'wg-bpf-map.service'])
        elif run(['systemctl', 'is-active', '--quiet', 'wg-bpf-map.service'], check=False).returncode:
            run(['systemctl', 'restart', 'wg-bpf-map.service'])
        atomic(state, pair)


def commit_ports(pair):
    if load(RUN / 'transport.json') != pair:
        raise RuntimeError('Refusing to commit ports different from loaded transport')
    atomic(PORT_CONFIG, pair)


def retire_legacy(proc=Path('/proc')):
    """Retire only exact legacy map executables, using pidfds against PID reuse."""
    managed = int(run(['systemctl', 'show', '-p', 'MainPID', '--value', 'wg-bpf-map.service']) or '0')
    retired = []
    for path in proc.iterdir():
        if not path.name.isdigit() or int(path.name) == managed:
            continue
        fd = None
        try:
            if (path / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0') != [b'/root/wg-bpf/v5/map']:
                continue
            fd = os.pidfd_open(int(path.name))
            args = (path / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
            if args != [b'/root/wg-bpf/v5/map']:
                continue
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            poll = select.poll()
            poll.register(fd, select.POLLIN)
            if not poll.poll(2000):
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                if not poll.poll(2000):
                    raise RuntimeError('Legacy map process did not exit')
            retired.append(int(path.name))
        except (FileNotFoundError, ProcessLookupError):
            pass
        finally:
            if fd is not None:
                os.close(fd)
    return retired


def default_route(cfg):
    routes = json.loads(run(['ip', '-j', '-4', 'route', 'show', 'table', 'main']))
    return network_routes.default_route(network_routes.unmanaged(routes, {}, [cfg['interface']]))


def route_argv(prefix, route, table='main'):
    args = ['ip', '-4', 'route', 'replace', prefix, 'table', str(table)]
    if route.get('gateway'):
        args += ['via', route['gateway']]
    return args + ['dev', route['dev']]


def routes(cfg):
    if cfg['role'] != 'client':
        return
    all_routes = json.loads(run(['ip', '-j', '-4', 'route', 'show', 'table', 'main']))
    owned_path = STATE / 'management-routes.json'
    owned = network_routes.load_owned(owned_path)
    candidates = network_routes.unmanaged(all_routes, owned, [cfg['interface']])
    route = network_routes.default_route(candidates, required=False)
    updated = {}
    for address in sorted(set([cfg['server_address']] + cfg.get('management_sources', []))):
        address = str(ipaddress.IPv4Address(address))
        selected = network_routes.best_route(address, candidates)
        if address == cfg['server_address'] and selected['dev'] != cfg['device']:
            raise RuntimeError('Peer uplink changed; rerun Ansible to attach BPF to the correct interface')
        run(route_argv(address + '/32', selected))
        updated[address] = {'dev': selected['dev'], 'gateway': selected.get('gateway')}
    atomic(owned_path, updated)
    mark = run(['wg', 'show', cfg['interface'], 'fwmark'])
    if mark != 'off':
        owned = []
        for prefix in (cfg['bypass_networks'] if route else []):
            args = route_argv(str(ipaddress.IPv4Network(prefix)), route, int(mark, 0))
            run(args)
            owned.append(args)
        atomic(RUN / 'routes.json', {'routes': owned})


def nat(cfg, up):
    # Dedicated table: never flush or restore the host's global firewall rules.
    table = 'wg_bpf_' + cfg['interface']
    current = run(['nft', '-j', 'list', 'table', 'ip', table], check=False)
    exists = current.returncode == 0
    if not up:
        if exists:
            run(['nft', 'delete', 'table', 'ip', table])
        return
    output = cfg['device'] if cfg['role'] == 'server' else cfg['interface']
    if exists:
        for item in json.loads(current.stdout).get('nftables', []):
            expr = item.get('rule', {}).get('expr', [])
            interface_matches = any(
                x.get('match', {}).get('left') == {'meta': {'key': 'oifname'}}
                and x['match'].get('right') == output for x in expr)
            if interface_matches and any('masquerade' in x for x in expr):
                return
    text = ('table ip ' + table + ' {\n chain postrouting {\n'
            ' type nat hook postrouting priority srcnat; policy accept;\n'
            ' oifname "' + output + '" counter masquerade\n }\n}\n')
    if exists:
        text = 'delete table ip ' + table + '\n' + text
    run(['nft', '-f', '-'], data=text)


def up(cfg):
    run(['sysctl', '-w', 'net.ipv4.ip_forward=1', 'net.ipv4.conf.all.src_valid_mark=1'])
    routes(cfg)
    nat(cfg, True)
    configure_transport(cfg, saved_ports(), force=True)


def down(cfg):
    run(['systemctl', 'stop', 'wg-bpf-map.service'])
    for direction in ('ingress', 'egress'):
        filters = run(['tc', 'filter', 'show', 'dev', cfg['device'], direction, 'pref', '49152'])
        if 'wg-' in filters:
            run(['tc', 'filter', 'del', 'dev', cfg['device'], direction, 'pref', '49152', 'handle', '1', 'bpf'])
    nat(cfg, False)
    recorded = RUN / 'routes.json'
    if recorded.exists():
        for args in load(recorded)['routes']:
            # Delete the exact prefix/gateway/device we installed, never flush a table.
            args[3] = 'del'
            run(args, check=False)
        recorded.unlink()
    state = RUN / 'transport.json'
    if state.exists():
        state.unlink()



def start(cfg):
    """Start the systemd-owned interface while excluding concurrent recovery."""
    RUN.mkdir(mode=0o700, exist_ok=True)
    lock_name = 'peer.lock' if cfg['role'] == 'server' else 'recovery.lock'
    with (RUN / lock_name).open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if run(['wg', 'show', cfg['interface']], check=False).returncode == 0:
            log('Recreating existing ' + cfg['interface'] + ' under systemd control')
            run(['wg-quick', 'down', cfg['interface']], timeout=60)
        run(['wg-quick', 'up', cfg['interface']], timeout=60)


def ensure(cfg):
    if run(['wg', 'show', cfg['interface']], check=False).returncode:
        log('WireGuard interface missing; bringing it up')
        run(['wg-quick', 'up', cfg['interface']], timeout=60)
    routes(cfg)
    nat(cfg, True)
    configure_transport(cfg, saved_ports())
    if run(['wg', 'show', cfg['interface'], 'listen-port']) != '3':
        run(['wg', 'set', cfg['interface'], 'listen-port', '3'])
    if cfg['peer_key'] not in run(['wg', 'show', cfg['interface'], 'peers']).split():
        stripped = run(['wg-quick', 'strip', cfg['interface']])
        run(['wg', 'syncconf', cfg['interface'], '/dev/stdin'], data=stripped)


def handshake(cfg):
    for line in run(['wg', 'show', cfg['interface'], 'latest-handshakes']).splitlines():
        peer, stamp = line.split()
        if peer == cfg['peer_key']:
            return int(stamp)
    raise RuntimeError('Configured WireGuard peer is missing')


def ping(cfg):
    return run(['ping', '-n', '-I', cfg['interface'], '-c', '1', '-W', '2', cfg['peer_tunnel_ip']],
               timeout=4, check=False).returncode == 0


def verify(cfg, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if ping(cfg) and 0 <= time.time() - handshake(cfg) < cfg['stale_seconds']:
            return True
        time.sleep(1)
    return False


def remote(cfg, command):
    for port in cfg.get('knock_ports', []):
        try:
            with socket.create_connection((cfg['server_address'], int(port)), timeout=1):
                pass
        except OSError:
            pass
    return run(['ssh', '-n', '-i', '/etc/wireguard/recovery/id_ed25519',
                '-p', str(cfg['server_ssh_port']), '-o', 'IPQoS=none', '-o', 'IdentitiesOnly=yes',
                '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile=/etc/wireguard/recovery/known_hosts',
                '-o', 'ConnectTimeout=7', '-o', 'ConnectionAttempts=1',
                '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=1',
                cfg['recovery_user'] + '@' + cfg['server_address'], command], timeout=25)


def remote_pair(value):
    p = json.loads(value)
    return ports(p['server'], p['client'])


def rotate(cfg):
    # Remote committed state is authoritative after an interrupted two-host commit.
    original = remote_pair(remote(cfg, 'status'))
    local_saved = saved_ports()
    atomic(STATE / 'last-attempt.json', {'time': time.time()})
    committed = False
    try:
        remote(cfg, 'reset')
        configure_transport(cfg, original, force=True)
        run(['wg', 'set', cfg['interface'], 'listen-port', '3', 'peer', cfg['peer_key'],
             'endpoint', cfg['server_address'] + ':3', 'persistent-keepalive', '25'])
        if verify(cfg, cfg['verify_seconds']):
            commit_ports(original)
            committed = True
            log('RECOVERED: BPF repaired; committed outer ports ' + json.dumps(original))
            return
        pairs = [(s, c) for s in range(6000, 6007) for c in range(6007, 6014)
                 if ports(s, c) != original]
        random.shuffle(pairs)
        for server, client in pairs[:cfg['candidates_per_cycle']]:
            pair = ports(server, client)
            log('Trying outer UDP ports ' + json.dumps(pair))
            try:
                remote(cfg, f'set {server} {client}')
                configure_transport(cfg, pair)
                if verify(cfg, cfg['verify_seconds']):
                    remote(cfg, f'commit {server} {client}')
                    commit_ports(pair)
                    committed = True
                    log('RECOVERED: outer UDP ports verified and saved ' + json.dumps(pair))
                    return
            except Exception as e:
                log('Candidate failed: ' + str(e))
        raise RuntimeError('No verified outer port pair; timer will retry automatically')
    finally:
        if not committed:
            try:
                remote(cfg, f'set {original["server"]} {original["client"]}')
            except Exception as e:
                log('Remote rollback unavailable: ' + str(e))
            configure_transport(cfg, local_saved)
            log('Rolled back runtime transport; saved configuration retained')


def check(cfg):
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    RUN.mkdir(mode=0o700, exist_ok=True)
    with (RUN / 'recovery.lock').open('w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        ensure(cfg)
        if ping(cfg):
            atomic(STATE / 'health.json', {'healthy': True, 'time': time.time(), 'handshake': handshake(cfg)})
            return
        stamp = handshake(cfg)
        age = time.time() - stamp if stamp else float('inf')
        if age < cfg['stale_seconds']:
            log('Probe failed; handshake is recent, waiting')
            atomic(STATE / 'health.json', {'healthy': False, 'time': time.time(), 'reason': 'probe_failed_recent_handshake'})
            return
        attempt = STATE / 'last-attempt.json'
        if attempt.exists() and time.time() - load(attempt)['time'] < cfg['cooldown_seconds']:
            log('Tunnel down; waiting for recovery cooldown')
            atomic(STATE / 'health.json', {'healthy': False, 'time': time.time(), 'reason': 'cooldown'})
            return
        try:
            rotate(cfg)
            atomic(STATE / 'health.json', {'healthy': True, 'time': time.time(), 'handshake': handshake(cfg)})
        except Exception as e:
            atomic(STATE / 'health.json', {'healthy': False, 'time': time.time(), 'reason': str(e)})
            raise


def status(cfg):
    stamp = handshake(cfg)
    return {'role': cfg['role'], 'outer_ports': saved_ports(),
            'handshake_age_seconds': int(time.time() - stamp) if stamp else None,
            'map_active': run(['systemctl', 'is-active', '--quiet', 'wg-bpf-map.service'], check=False).returncode == 0}


def peer(cfg, command):
    # Forced SSH command, invoked via a narrowly-scoped sudo dispatcher.
    if cfg['role'] != 'server':
        raise ValueError('Remote commands are supported only on the server')
    args = command.split()
    if args == ['status']:
        return json.dumps(saved_ports())
    if args == ['reset']:
        ensure(cfg)
        configure_transport(cfg, saved_ports(), force=True)
        return 'ok'
    if len(args) == 3 and args[0] in ('set', 'commit'):
        pair = ports(args[1], args[2])
        if args[0] == 'set':
            ensure(cfg)
            configure_transport(cfg, pair)
        else:
            commit_ports(pair)
        return 'ok'
    raise ValueError('Allowed commands: status, reset, set S C, commit S C')


def main(argv=None):
    cfg = load(CONFIG)
    args = sys.argv[1:] if argv is None else argv
    if args == ['start']:
        start(cfg)
    elif args == ['up']:
        up(cfg)
    elif args == ['down']:
        down(cfg)
    elif args == ['ensure']:
        ensure(cfg)
    elif args == ['retire-legacy']:
        print(json.dumps({'retired': retire_legacy()}))
    elif args == ['check'] and cfg['role'] == 'client':
        check(cfg)
    elif args == ['status']:
        print(json.dumps(status(cfg)))
    elif args == ['verify']:
        if not verify(cfg, cfg['verify_seconds']):
            raise RuntimeError('Tunnel verification failed')
        print('Handshake and tunnel traffic verified')
    elif len(args) == 2 and args[0] == 'peer':
        RUN.mkdir(mode=0o700, exist_ok=True)
        with (RUN / 'peer.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            print(peer(cfg, args[1]))
    else:
        raise ValueError('Usage: wg-bpf start|up|down|ensure|check|status|verify')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        log('ERROR: ' + str(exc))
        sys.exit(1)
