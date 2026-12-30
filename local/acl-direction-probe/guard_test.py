#!/usr/bin/env python3
"""Internet-egress guard regression with real packets, both backends in parallel.

Each backend runs in one disposable container without external networking. The
container is the gateway; clients, the WAN side and a published service live in
network namespaces inside it. The policy is what an unpatched server sends: the
0.0.0.0/0 and ::/0 grants also reach the ACL-IN chain.
"""
import base64
import concurrent.futures
import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parents[2]
IMAGE = os.environ.get('PROBE_IMAGE', 'local/netclient-acl-probe:v1.8.5')
ART = HERE / '.local-artifacts' / 'guard-test'

SETUP = r'''
set -e
for ns in sw r3 m4 wan svc; do ip netns add $ns; ip -n $ns link set lo up; done
ip link set lo up
ip -n sw link add br0 type bridge; ip -n sw link set br0 up
port() { ip -n sw link set "$1" master br0; ip -n sw link set "$1" up; }
ip link add netmaker type veth peer name p-gw netns sw; port p-gw
ip addr add 100.64.0.6/32 dev netmaker; ip addr add fd64::6/128 dev netmaker nodad; ip link set netmaker up
client() {
  ip -n $1 link add eth0 type veth peer name p-$1 netns sw; port p-$1
  ip -n $1 addr add $2/32 dev eth0; ip -n $1 addr add $3/128 dev eth0 nodad; ip -n $1 link set eth0 up
  ip -n $1 route add 100.64.0.6 dev eth0; ip -n $1 route add default via 100.64.0.6
  ip -n $1 -6 route add fd64::6 dev eth0; ip -n $1 -6 route add default via fd64::6
  ip route add $2/32 dev netmaker; ip -6 route add $3/128 dev netmaker
  # WireGuard has no neighbour discovery, so the policy does not have to admit it.
  ip -n $1 neigh add fd64::6 lladdr $(cat /sys/class/net/netmaker/address) dev eth0 nud permanent
  ip neigh add $3 lladdr $(ip netns exec $1 cat /sys/class/net/eth0/address) dev netmaker nud permanent
}
client r3 100.64.0.253 fd64::253
client m4 100.64.0.254 fd64::254
ip link add ens5 type veth peer name eth0 netns wan
ip addr add 172.31.0.2/16 dev ens5; ip addr add 198.51.100.7/32 dev ens5; ip addr add fd00:31::2/64 dev ens5 nodad; ip link set ens5 up
ip -n wan addr add 172.31.0.5/16 dev eth0; ip -n wan addr add fd00:31::5/64 dev eth0 nodad; ip -n wan link set eth0 up
for a in 172.31.16.10/32 169.254.169.254/32 10.0.0.1/32 1.1.1.1/32; do ip -n wan addr add $a dev lo; done
for a in fd00:ec2::254/128 fd00:16::10/128 2606:4700:4700::1111/128; do ip -n wan addr add $a dev lo nodad; done
ip route add default via 172.31.0.5; ip route add 172.31.16.0/24 via 172.31.0.5; ip route add 169.254.0.0/16 via 172.31.0.5
ip -6 route add default via fd00:31::5
ip link add docker9 type veth peer name eth0 netns svc
ip addr add 172.18.0.1/24 dev docker9; ip link set docker9 up
ip -n svc addr add 172.18.0.2/24 dev eth0; ip -n svc link set eth0 up; ip -n svc route add default via 172.18.0.1
nft 'table ip published { chain prerouting { type nat hook prerouting priority -100; iifname != "docker9" fib daddr type local tcp dport 8090 dnat to 172.18.0.2:18080; }; }'
for ns in r3 m4 wan svc; do ACL_DIRECTION_ECHO_ONLY=1 ip netns exec $ns acl-direction-probe serve - & done
ACL_DIRECTION_LOCAL_ADDRESS=100.64.0.6 exec acl-direction-probe serve /fixture.json "$FIREWALL_BACKEND"
'''


def net(cidr):
    n = ipaddress.ip_network(cidr)
    return {'IP': str(n.network_address), 'Mask': base64.b64encode(n.netmask.packed).decode()}


def acl(key, src, dst):
    """src and dst mix families; the wire format separates them."""
    v4, v6 = (lambda l: [net(c) for c in l if ':' not in c]), (lambda l: [net(c) for c in l if ':' in c])
    return {'id': key, 'ip_list': v4(src), 'ip6_list': v6(src), 'dst': v4(dst), 'dst6': v6(dst),
            'allowed_protocols': 'all', 'allowed_ports': [], 'Allowed': True, 'direction': 0}


def allow(src, *dst):
    return [{'src_ip': net(src), 'dst_ip': net(d), 'allowed_protocols': 'all', 'allowed_ports': [], 'allow': True} for d in dst]


R3, M4 = ['100.64.0.253/32', 'fd64::253/128'], ['100.64.0.254/32', 'fd64::254/128']
INTERNET, LAN = ['0.0.0.0/0', '::/0'], ['172.31.16.0/24', 'fd00:16::/64']
GATEWAY = ['100.64.0.6/32', 'fd64::6/128']


def keyed(*rules):
    return {r['id']: r for r in rules}


POLICY = {
    'allow_all': False, 'is_egress_gw': True, 'is_ingress_gw': True,
    # The server leaves a gateway's own config-file clients out of acl_rules: what
    # m4 may reach on the gateway, published ports included, is only in ingress_info.
    'acl_rules': keyed(acl('guest', R3, INTERNET)),
    'ingress_info': {'i': {'ingress_id': 'i', 'rules': [r for family in (0, 1) for r in
                     allow(R3[family], INTERNET[family]) + allow(M4[family], GATEWAY[family], INTERNET[family], R3[family])]}},
    'egress_info': {'e': {
        'egress_id': 'e', 'network': net('100.64.0.0/16'), 'network6': net('fd64::/64'),
        'egress_gateway_cfg': {'ranges_with_metric': [{'network': r, 'nat': True} for r in INTERNET + LAN]},
        'egress_fw_rules': keyed(acl('internet', R3 + M4, INTERNET), acl('lan', M4, LAN))}},
}

PUBLIC = ['1.1.1.1:18080', '[2606:4700:4700::1111]:18080']
LAN_HOSTS = ['172.31.16.10:18080', '[fd00:16::10]:18080']
GATEWAY_HOSTS = ['100.64.0.6:18080', '[fd64::6]:18080', '100.64.0.6:8090']
PRIVATE = ['172.31.0.5:18080', '169.254.169.254:18080', '10.0.0.1:18080', '172.18.0.2:18080',
           '[fd00:ec2::254]:18080', '[fd00:31::5]:18080']
LOCAL_PUBLIC = ['198.51.100.7:18080', '198.51.100.7:8090']
CHECKS = [('r3', t, True) for t in PUBLIC]
CHECKS += [('r3', t, False) for t in LAN_HOSTS + GATEWAY_HOSTS + PRIVATE + LOCAL_PUBLIC + ['100.64.0.254:18080', '[fd64::254]:18080']]
CHECKS += [('m4', t, True) for t in PUBLIC + LAN_HOSTS + GATEWAY_HOSTS + ['100.64.0.253:18080', '[fd64::253]:18080']]
CHECKS += [('m4', t, False) for t in PRIVATE + LOCAL_PUBLIC]


def docker(*args):
    return subprocess.run(['docker', *args], text=True, capture_output=True)


def backend(name):
    box = f'nm-guard-{name}-{os.getpid()}'
    p = docker('run', '-d', '--name', box, '--network', 'none', '--cap-add', 'NET_ADMIN', '--cap-add', 'SYS_ADMIN',
               '--security-opt', 'apparmor=unconfined', '--sysctl', 'net.ipv4.ip_forward=1', '--sysctl', 'net.ipv6.conf.all.forwarding=1',
               '--sysctl', 'net.ipv6.conf.all.disable_ipv6=0', '--sysctl', 'net.ipv6.conf.default.disable_ipv6=0',
               '--sysctl', 'net.ipv4.conf.all.send_redirects=0', '-e', 'FIREWALL_BACKEND=' + name,
               '-v', f'{ART}/policy.json:/fixture.json:ro', '--entrypoint', 'sh', IMAGE, '-c', SETUP)
    if p.returncode:
        return [f'{name}: container did not start: {p.stderr}']
    try:
        for _ in range(100):
            if docker('logs', box).stdout.count('READY') == 5:
                break
            time.sleep(.1)
        else:
            logs = docker('logs', box)
            return [f'{name}: setup failed\n{logs.stdout[-1500:]}\n{logs.stderr[-1500:]}']

        def probe(check):
            ns, target, allowed = check
            r = docker('exec', box, 'ip', 'netns', 'exec', ns, 'acl-direction-probe', 'connect', 'tcp', target)
            out = r.stdout + r.stderr
            # Only a silent drop counts as blocked; a refusal means the packet got through.
            ok = ('PASS' in out) if allowed else (r.returncode != 0 and 'timeout' in out)
            return None if ok else f'{name}: {ns} -> {target}: expected {"reply" if allowed else "drop"}, got {out.strip()}'

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            failures = [f for f in pool.map(probe, CHECKS) if f]
        (ART / f'{name}-ruleset.txt').write_text(docker('exec', box, 'nft', '-a', 'list', 'ruleset').stdout)
        return failures
    finally:
        docker('rm', '-f', box)


if __name__ == '__main__':
    ART.mkdir(parents=True, exist_ok=True)
    (ART / 'policy.json').write_text(json.dumps(POLICY))
    names = ('iptables', 'nftables')
    with concurrent.futures.ThreadPoolExecutor() as pool:
        results = dict(zip(names, pool.map(backend, names)))
    for name, failures in results.items():
        print(f'{name}: {len(CHECKS) - len(failures)}/{len(CHECKS)} checks passed')
        for f in failures:
            print('  ' + f)
    sys.exit(any(results.values()))
