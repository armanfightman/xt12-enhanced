# Policy v1

Start with [minimal.json](../examples/minimal.json) and compare [streaming.json](../examples/streaming.json). Validate a file with `go run . validate examples/minimal.json`. Exit status zero means the compiler accepted the document. An error goes to stderr and exits nonzero. No credentials belong in a policy.

## Document

Use UTF-8 JSON without a byte order mark. The limit is 32,768 bytes, including whitespace. Field names are case-sensitive. Duplicate keys, unknown fields, nulls, fractional numbers and exponent notation are rejected.

| Field | Type and meaning |
| --- | --- |
| `version` | Required integer, currently 1 |
| `groups` | Required array of domain groups, even if empty |
| `rules` | Required array of rules. Earlier priorities win, regardless of input order |
| `devices` | Optional array of groups of client IPv4 addresses |
| `connections` | Optional bindings between stable names and native WireGuard slots |
| `checkedDNS` | Optional boolean, false by default. The experimental mode adds set checks before answering. It needs a compatible local resolver in the lab |

Each array has its own ID namespace. Use 1–24 ASCII characters starting with a letter or digit. Later characters may also include underscores and hyphens. Names are display labels of 1–48 letters, decimal digits, spaces or `._()-` with no surrounding spaces.

- A domain group has `id`, optional `name` and a nonempty `domains` array. Use ASCII DNS names with at least two labels of 1–63 characters each. Use letters, digits and interior hyphens. The last label needs an ASCII letter. The normalized name without the trailing dot must fit in 253 characters. Omit schemes, paths and wildcards. Local names are reserved. Each suffix includes its subdomains. Case and a final dot are normalized before duplicate checks.
- A device group has `id`, `name` and `addresses` containing 1–16 distinct RFC 1918 IPv4 addresses. DHCP reservations are managed separately.
- A connection has `id`, `name`, `slot` and boolean `enabled`. Slots `wgc1` through `wgc5` must be unique. Connection IDs cannot be `wan` or `wgc` followed by digits, in any case. An enabled rule cannot select a disabled binding, even through the slot name.

## Rule fields

| Field | Meaning |
| --- | --- |
| `id`, `priority`, `enabled` | Required ID, unique integer from 1 through 9999, and boolean. Disabled rules still need valid fields and unique priorities |
| `source` | Optional. Omit it or use an empty string for all clients on the main LAN. Otherwise use one private IPv4 address or `@deviceGroupId` |
| `target` | Required domain suffix, `@domainGroupId`, public IPv4 address, aligned public IPv4 prefix /8 through /32, or `*`. Special ranges including TEST-NET are rejected |
| `via` | Required connection ID, slot name, or `wan` |
| `fallback` | Required `block` or `wan`. Direct WAN requires `wan`. A VPN rule with WAN fallback permits direct traffic if the primary loses its route |
| `backup` | Optional different VPN slot or binding. Requires a VPN primary and `block`. Do not supply an empty backup string |

A `*` target requires a nonempty source, a VPN and block fallback. Up to 48 groups of each kind, 512 domain entries including disabled rules, 96 rules and 96 expanded active matches are allowed. Separate generated DNS limits apply. See [selection and shared-IP behavior](architecture.md).

## Diagnosing a rejection

| CLI code | What to check |
| --- | --- |
| `input` | File path, readability and byte limit |
| `field`, `required`, `type` | Duplicate or misspelled field, missing value, wrong data type |
| `priority` | Repeated priority or value outside 1–9999 |
| `target`, `domain` | Unacceptable address range, invalid suffix or missing group prefix |
| `domain_label` | A group contains an empty, overlong or malformed DNS label |
| `missing_group`, `missing_device_group` | Match the ID after `@` against the correct list |
| `device_default`, `backup`, `connection_disabled` | Check the wildcard, backup and binding constraints above |
| `match_limit` | Count each enabled group rule once per client address |
| `dns_depth`, `dns_size` | Reduce overlapping suffixes or the number of generated DNS sets |

Try changing the second priority in a disposable copy of `streaming.json` from 20 to 10. The CLI should reject it with `priority`. Importing the same invalid file leaves the previous browser draft intact. Export can reorder rules, addresses and names, omit empty optional fields and remove a false `checkedDNS` field.
