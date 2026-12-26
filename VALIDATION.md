# Validation — 2026-11-04

## Supported deployment

Debian 12/13, x86_64, systemd; one server/client pair with wg0 per inventory.
Other operating systems and CPU architectures have not been validated. SSH,
sudo where needed, working Debian repositories and IP connectivity are prerequisites.
No account name, controller address, site subnet or private password is embedded
in the active runtime or role. Inventory supplies the deployment login details.
The monitor runs locally on the client; recovery uses its dedicated restricted
SSH key directly to the server and does not require the Ansible controller.

## Checks completed

- 37 Python unit/regression tests: PASS.
- Canonical BPF/map assets and all 49 permitted reciprocal UDP port pairs: PASS.
- TCP/SSH port 22 is never selected as a WireGuard outer port.
- Real installation: Debian 12 server 195.216.168.36 and Debian 13 client
  192.168.35.98. Working handshake, traffic, map services and restricted recovery SSH.
- A second identical deployment before the final portability additions reported
  changed=0, failed=0 on both hosts.
- Actual lifecycle checks: map SIGKILL restart, deleted BPF filters repaired,
  missing WG interface repaired despite an active systemd unit, alternate fwmark
  table 51821 and exact owned-route cleanup: PASS.
- Recovery key rejected an arbitrary `id` command; identity and saved ports retained.
- Actual timer-only outage test: blocked the server's active UDP 6000 with a
  temporary tc filter and removed the client interface. The client restored WG,
  tried candidate pairs, then verified and committed server 6004/client 6012 on
  both peers. The temporary blocking filter was removed afterwards.
- The live test harness was interrupted during its wait; the autonomous timer's
  successful recovery was separately verified from logs and both peers' state.
- No complete host reboot has been performed; boot enablement and WG service
  stop/start were checked. Continuous availability cannot be guaranteed when
  transport, SSH or the hosts themselves are unavailable.

## Final portability additions

Physical route discovery uses actual main-table routes, including on-link
management destinations. Existing managed /32 routes are excluded when finding
the physical path. Tunnel address selection retains a suitable existing pair or
selects a deterministic free subnet avoiding both hosts' physical networks.
These additions passed isolated regression coverage and the final live Ansible
deployment: both hosts failed=0/unreachable=0; existing tunnel addresses and
outer ports 6004/6012 preserved. Final handshake age was 2 seconds and map active.
The final portability run skipped package installation because dependencies had
already been installed successfully; a repeated repository cache refresh was slow.
SSH pipelining and short-lived ControlMaster reuse resolved repeated transfer stalls.

The site-specific ens35 router on 192.168.35.98 is installed separately and is
not part of this package.

## Reproduce offline checks

    python3 tools/validate_assets.py
    .venv/bin/python -m unittest discover -s tests -v
    ./run.sh -i ../tests/inventory.syntax --syntax-check

Deploy a chosen pair after editing ansible/inventory:

    ./run.sh --ask-become-pass

Ansible Core is isolated in the controller's package-local .venv. No runtime
monitor requires this directory or its Python environment after installation.

## Final repeat deployment

The final source was deployed again with the already-installed dependencies
retained (`-e wg_install_packages=false`): server1 and client1 each reported
ok=48, changed=0, failed=0, unreachable=0. Final handshake age was 18 seconds,
map_active=true, and verified outer ports remained server 6004/client 6012.

The independently installed ens35 forwarding service remained enabled/active,
with its two policy rules and routing tables intact. Live counters showed over
150,000 forwarded packets and over 108,000 return packets after deployment.
Its configuration remains outside this source package.

## Interactive SSH bootstrap update

The default ./run.sh now prepares SSH access before deployment. It asks for the
controller key path and each host's username, SSH password and (for non-root
accounts) sudo password separately. Existing private keys are reused; missing
keys are generated as Ed25519. Key installation preserves authorized_keys and
avoids duplicate entries. Passwordless SSH and sudo are verified before Ansible.
Changed SSH host keys stop setup instead of disabling verification.

Passwords use an inherited pipe for sshpass, SSH stdin for sudo validation and
an anonymous Linux memfd inventory overlay for Ansible. No password file or
plaintext password argument is created. Per-host sudo passwords use literal
unsafe-tagged values so template characters are not evaluated. The original
inventory is not rewritten. --non-interactive preserves the original Ansible
workflow; syntax/list/check modes skip SSH setup.

46 unit/regression tests passed, including 9 new bootstrap tests. Checks cover
key generation/reuse, idempotent authorized_keys append, password pipe handling,
per-host literal credential parsing by Ansible, changed-host-key rejection,
read-only/noninteractive behavior and the two-user wizard handoff.
The real launcher was opened as the normal controller user and cancelled at
the username prompt, before any target connection or deployment. Syntax checking
also passed. No new WireGuard deployment was performed for this launcher update.

## Interactive destination prompts

Every ordinary ./run.sh invocation now asks for both server and client addresses
before key selection or SSH preparation. Inventory values are defaults only;
entered addresses override ansible_host/ansible_ssh_host in the anonymous runtime
inventory and are used consistently by SSH bootstrap and the deployment.
The original inventory is not modified. IPv4/DNS input is validated and identical
server/client address strings are rejected before connecting. IPv6 remains
unsupported by this IPv4 runtime. Noninteractive and read-only modes are unchanged.

49 tests passed, including address override propagation, keeping defaults without
mutating inventory, malformed input rejection and duplicate destination rejection.
Ansible syntax checking passed. No installation on destination hosts was run.

## Managed systemd startup regression

A complete interactive deployment to server 23.26.0.235 and client 192.168.35.97
reproduced `wg-quick: wg0 already exists`: the kernel interface was present while
its systemd service was failed/inactive. The package now installs a wg-quick
service drop-in using `wg-bpf start`. The managed start command serializes against
server peer operations or client recovery, removes a pre-existing managed
interface using wg-quick, and starts it using the saved configuration.

52 unit/regression tests passed. New cases cover existing interfaces for both
roles, a missing interface, cleanup failure and releasing the lifecycle lock.
Ansible syntax checking passed. The full interactive deployment then completed
with failed=0 and unreachable=0 on both hosts. Server and client each reported
ok=54. Final client status had a five-second handshake, active map service and
verified tunnel traffic; saved outer ports were server 6006/client 6013.

## Optional Uptime Kuma endpoint

An optional client HTTP monitor is packaged behind wg_health_enabled=false.
When enabled, Ansible installs/enables wg-bpf-health.service and verifies its
HTTP response. Default TCP port is 8080, IPv4 bind is 0.0.0.0 and maximum peer
handshake age is 120 seconds. GET/HEAD / and /health return 200 when all peers
have recent handshakes or 503 for missing/stale/invalid state and command errors.
A separate service name keeps ownership clear. Disabling the option stops and
disables only the package's wg-bpf-health.service if it exists.

56 tests passed, including real local HTTP 200/503/404 and HEAD handling, stale,
zero, missing and future handshakes, multiple peers, and command failure/timeout.
The user selected yes at the new interactive Kuma prompt. The final complete
deployment succeeded on both hosts. The client HTTP endpoint was verified from
another machine with HTTP 200 UP, and wg-bpf-health.service, wg-quick@wg0 and
wg-auto-recover.timer were all active and enabled at boot. The final client
handshake age was three seconds and the map service was active.

58 tests passed after adding yes/no prompting and forwarding the selected option
to Ansible. In interactive mode the explicit answer takes precedence; unattended
use remains available through --non-interactive -e wg_health_enabled=true.
