# From a policy to an exit

## Work through the example

In [streaming.json](../examples/streaming.json), `@screens` refers to a device group in the source field. In the target field, `@media` refers to a domain group. Both use stable IDs. Labels are for display. An omitted or empty source matches all clients on the main LAN. A nonempty source must be a private IPv4 address or a device group. The wildcard target requires a nonempty source. The example uses synthetic RFC 1918 addresses because documentation prefixes fail the source check. Targets use reserved example names. No address is looked up during validation.

| Condition for a member of screens | Intended decision |
| --- | --- |
| shop.video.example | Priority 10 explicitly permits WAN. |
| video.example or a subdomain without a higher-priority match | Priority 20 uses wgc1, then wgc2, then blocks recognized traffic if the primary route is missing and no backup qualifies. |
| Unmatched address | Normally WAN. Retained denial history can also block it. |

A failed TCP probe has different semantics from a missing route. If the primary still has a route and the backup does not qualify, the primary can remain selected after probe failure. See the selection logic in [routing.go](../routing.go).

These are policy decisions. Actual forwarding sees addresses. When both names resolve to the same address for one source, priority can allow both through WAN. The compiler cannot see an application's intended hostname on an arbitrary packet.

## Two execution paths

```text
File mode   Browser draft <--> policy JSON --> Go validator --> counts or error

Lab model   Policy --> compiler --> selectors --> route --> egress guard
                            ^            ^
            Router DNS --> IPv4 sets     |
            WireGuard slot state --------+
```

The offline path stops before network operations. In the lab, matching depends on both policy and observed state. See the [field reference](policy.md).

## Components and ownership

1. [policy.go](../policy.go) parses a bounded v1 document, validates fields, resolves names to slots and sorts rules by ascending priority. [policy.js](../web/policy.js) supplies the browser parser. [policy_parity_test.go](../policy_parity_test.go) checks the canonical JSON and acceptance result against the same generated cases.
2. [merlin.go](../merlin.go) checks the primary role, release fields and add-on prerequisites. [install.go](../install.go) owns the extension's files, marked hook blocks and embedded panel. Existing firmware services own DHCP, VPN secrets and interface provisioning. Binding a slot does not start a client.
3. [network.go](../network.go) reconciles owned kernel objects. [routing.go](../routing.go) builds selectors and an independent forwarding guard. [monitor.go](../monitor.go) can evaluate an explicitly enabled pair using two TCP targets. A handshake or a successful probe alone cannot establish application delivery.
4. Ordinary DNS uses dnsmasq and ipset. With `checkedDNS` enabled, [dnswire.go](../dnswire.go) checks the answer chain. [gate.go](../gate.go) and [gate_linux.go](../gate_linux.go) coordinate admission and check set state before returning an answer. [recall.go](../recall.go) retains denial information in volatile storage. History can restrict WAN use. It never grants a tunnel.
5. [control.go](../control.go) coordinates updates, verification and rollback. [web.go](../web.go) handles bounded requests with revision checks. [console.go](../console.go) implements the desktop HTTPS bridge with client certificates and pinned SSH. The file-mode editor needs neither a bridge nor a network.

## Input budget

| Field | Limit or constraint |
| --- | --- |
| Encoded document | 32,768 bytes, UTF-8 JSON, integer priorities from 1 to 9,999, unique across rules |
| Groups | 48 domain groups and 48 device groups, 1–16 distinct private IPv4 addresses per device group |
| Names and selectors | 512 domain entries including disabled rules, 96 rules and 96 expanded active matches |
| Slots | Five native WireGuard slots. A backup must differ from the primary and requires block fallback. |
| Wildcard | `*` requires a source, a VPN and block fallback. Explicit WAN requires WAN fallback. |

Additional limits apply to generated DNS entries and overlapping suffix sets. Use the validator as the authority. Private addresses identify assignments. A reassigned DHCP lease can change who matches a rule.
