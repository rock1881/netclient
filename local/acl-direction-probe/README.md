# Directional ACL and Docker published ports

This branch starts at Netclient v1.8.5. The standard Linux client enforces
directional host rules supplied by the patched server. In our isolated network,
authorized connections to published container ports timed out with the standard
client on both firewall backends. The additional rules on this branch handle
that forwarding path on hosts publishing services.

## Build the client

From the repository root, use Go 1.26 or later. The deployment used Go 1.27.4.
Match GOARCH and the Docker platform to the destination host.

```sh
mkdir -p .local-artifacts/client
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o .local-artifacts/client/netclient .
docker build --platform linux/arm64 -t local/netclient:v1.8.5-acl-dnat -f local/acl-direction-probe/Dockerfile.client .local-artifacts/client
```

Use the existing persistent /etc/netclient for an enrolled host. Keep the
previous host network mode and privileges. Start /root/netclient daemon and
check the interface identity and address before retiring the old container.

Published builds come from `.github/workflows/publish.yml`: static amd64/arm64
binaries and the multi-arch image `ghcr.io/rock1881/netclient`, assembled by
`Dockerfile.release` from the same binaries.

## Run isolated tests

The probe calls the production firewall package. Its initialization resets
Netmaker chains. Run it only inside disposable containers with private network
namespaces. Use a dedicated test Docker engine with no conflicting container names.

First run TestCEDirectionPolicyAndPeerUpdates in the sibling netmaker-185
checkout with ACL_DIRECTION_FIXTURE_DIR set to its .local-artifacts directory.
Then run the following from the Netclient root.

```sh
mkdir -p .local-artifacts
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o .local-artifacts/acl-direction-probe ./local/acl-direction-probe
docker build --platform linux/amd64 -t local/netclient-acl-probe:v1.8.5 -f local/acl-direction-probe/Dockerfile .
python3 local/acl-direction-probe/test.py
python3 local/acl-direction-probe/dnat_test.py
python3 local/acl-direction-probe/guard_test.py
```

The directional test checks TCP, UDP, ICMP, replies and reverse new flows
with iptables and nftables. On Linux, run the Go unit tests with
`go test ./firewall -run '^TestDNATACLConstraints$' -count=1` in isolation.

## Docker published-port regression

`dnat_test.py` creates two isolated networks and four disposable containers. It
translates mesh ports 8090/8091 to the same backend TCP port, plus a UDP mapping.
Both iptables and nftables must pass these checks:

- An authorized source can reach the permitted original mesh port and receive replies.
- A denied source, a different original port/protocol, and direct container-IP access
  remain blocked.
- A later host firewall rule can still reject the packet.
- Policy port changes, ranges, overlapping policies, and deletion affect new flows.
- The all-protocols/all-ports policy still works without admitting other sources.

Run `python3 local/acl-direction-probe/dnat_test.py` after rebuilding the probe image.
`ACL_DIRECTION_LOCAL_ADDRESS` supplies the router's own mesh IP in the test;
`SIGHUP` reloads the fixture through `firewall.ProcessAclRules`.

## Internet egress guard

A rule whose destination is `0.0.0.0/0` or `::/0` grants the public internet, not
every network the host can forward to. It jumps to `NETMAKER-INET-GUARD`, which
RETURNs reserved, private and mesh destinations to the calling chain and ACCEPTs
the rest. Explicit CIDR rules in the calling chain therefore keep working in any
order; without one, the packet reaches that chain's DROP.

- In `NETMAKER-ACL-IN` such a rule also excludes the host's own addresses.
- Such a rule never authorizes a published (DNAT) port.
- A rule without any destination is an "all resources" policy. It is accepted in
  `NETMAKER-ACL-IN`; in `NETMAKER-ACL-FWD` it covers the internet plus the ranges
  the gateway advertises.
- A rule that names destinations only in one family grants nothing in the other.

`guard_test.py` sends real IPv4/IPv6 packets through both backends with the policy
an unpatched server would deliver. Set `PROBE_IMAGE` to test another probe image.
The rule lifecycle runs against the kernel in a private network namespace:

```sh
go test -c -o firewall.test ./firewall
sudo unshare -n env NETCLIENT_KERNEL_TEST=1 ./firewall.test -test.run Kernel -test.v
```

## DNAT behavior

Docker translates the destination before the filter/FORWARD hook, so ordinary
INPUT ACLs for a mesh address do not protect or authorize a published container
port. `firewall/acl_dnat_linux.go` derives extra FORWARD rules from the existing
per-device ACL and, for config-file clients of this gateway, from the ingress rules
(the server leaves those clients out of the ACLs). They require ingress on the mesh interface, the allowed source,
DNAT in the original direction, and the original destination matching a local
mesh address. Protocol and port restrictions apply to the original published
port, not the container's translated port. Rules return to the host FORWARD chain
so downstream Docker/user firewall decisions remain effective.

Rules use the normal ACL update/delete lifecycle. Existing established sessions
retain the upstream conntrack behavior; deleting an ACL restricts new connections
rather than forcibly terminating existing sessions. Routed destinations still
require their existing egress policies. This change does not authorize an entire
Docker subnet. The code handles IPv4/IPv6 families; the live packet regression
currently covers IPv4.

The nftables dependency is pinned to official commit
`8a8ad2be810324e22fbfc7db3259d3d76e5d811d`, which fixes the one-byte conntrack
DIRECTION attribute encoding/decoding. v0.3.0 cannot read these rules back reliably,
which otherwise leaves obsolete DNAT permissions behind on policy updates.
