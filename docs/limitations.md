# Compatibility, evidence and recovery

**Do not install this snapshot.** The compatibility check targets an XT12 in primary router mode with the Merlin 3006.102.10 layout, add-on support and JFFS scripts. A matching version string cannot qualify kernel behavior. Stock ASUS firmware, other releases and mesh nodes have no deployment approval.

| Evidence level | What it establishes |
| --- | --- |
| Host tests in this tree | Parsing, rule compilation, mocked reconciliation, failure handling and local TLS behavior. They cannot establish real packet delivery. |
| Earlier lab.12 ARM64 guests | Synthetic IPv4 flows over two WireGuard paths, scoped DNS checks, service restart and policy recovery. The guest harness, original-language UI and raw traces are outside this import. These results have not been repeated for this build. |
| Physical XT12 | No deployment or acceptance of the extension. Boot, acceleration, flash usage, thermal behavior, wireless backhaul, roaming and long-term stability remain open. |

## What can go wrong

- Ordinary DNS can miss set insertion. Checked DNS costs latency and CPU, requires a compatible local upstream and does not provide DNSSEC validation. Full sets or an unavailable worker can prevent answers.
- Shared addresses, stale caches and independent resolvers can change the observed route. Suppressing an AAAA response does not secure IPv6. Guest networks, Dual WAN, QoS and other rule managers need separate qualification.
- Recovery after losing sets depends on surviving volatile history. A filter reset or cold boot can leave a period without enforcement. Existing TCP sessions can break on failover. Never treat a successful status response as proof of end-to-end containment.
- Experimental TUN slot descriptors in the source represent separate guest builds. No AmneziaWG, OpenVPN or VLESS engine is supplied. The panel cannot install VPN profiles.

## Back up and restore an offline draft

1. In file mode, choose **Settings → Export JSON** before editing. Save a dated copy outside the checkout. The file contains policy names, addresses and assignments. Treat it as sensitive even though it has no VPN keys.
2. Validate the saved copy with the same version of the CLI. Keep an older compatible copy before using new fields. A previous parser may reject them.
3. Reopen the local page. Import the copy in Settings and review the priority order, group membership and WAN exceptions. Export again and validate. Discard returns to the built-in draft, even after an import. Export before discarding if you need your edits. Domain order may be normalized. To start over, import [empty.json](../examples/empty.json).

This procedure restores only the browser draft. It cannot restore VPN credentials, firmware, DHCP state or a router. The Core's modeled rollback path is covered by [recovery tests](../recovery_test.go). A physical recovery procedure requires independent, device-specific qualification.
