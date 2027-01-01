# XT12 Enhanced

Independent experimental policy-routing extension for Asuswrt-Merlin on ASUS ZenWiFi Pro XT12.

Write rules such as “route video traffic from two displays through WireGuard but let the store use the direct connection”. Try the decision locally in a browser or validate the JSON with Go. Both work without a router.

**0.1.0-lab.12 · Source preview.** No physical router has been qualified. Do not deploy this build or rely on it for leak protection. This project is unaffiliated with ASUS and the Asuswrt-Merlin team.

## Quick start

### In a browser

1. Extract the full source archive or use a local checkout. Open [web/index.html](web/index.html) as a file in a recent desktop browser. Keep `web/policy.js` and `web/vendor/qr.js` in place. Look for **Offline · Lab only**.
2. Open **Settings → Import JSON**, select [streaming.json](examples/streaming.json) and confirm. Go to **Diagnostics**.
3. Enter `10.77.0.2` as the synthetic client. Check the two names below. The result is a prediction from the draft. The editor sends no test packets.

| Name | Expected decision |
| --- | --- |
| `video.example` | Lab tunnel, rule `stream`, priority 20 |
| `shop.video.example` | Direct internet, rule `store`, priority 10 |

**Settings → Export JSON** saves a copy. **Discard changes** restores the built-in draft. Closing the page loses unsaved edits.

### From a terminal

Use Go 1.27.5 on an x86-64 development machine. From the repository root, run

```sh
go run . version
go run . validate examples/minimal.json
go run . validate examples/streaming.json
```

Expected output

```text
0.1.0-lab.12
PASS v1 rules=1 groups=0 sets=1 devices=0 matches=1
PASS v1 rules=2 groups=1 sets=2 devices=1 matches=4
```

[The minimal example](examples/minimal.json) uses one domain and one native slot. The second policy expands two rules across two client addresses. The validator checks syntax and limits. It does not resolve a name or change a route.

![Offline editor showing the built-in sample before import](docs/panel.png)

## Where this fits

Merlin's [VPN Director](https://github.com/Asuswrt-Merlin/asuswrt-merlin.ng/wiki/VPN-Director) supports source and destination IP rules. XT12 Enhanced adds domain suffix groups, named device groups and explicit fallback decisions to a separate policy compiler. The Go Core translates DNS observations into IPv4 sets, selects an exit and checks the actual forwarding interface. The browser and Go validators share a test corpus. Merlin owns WireGuard profiles and DHCP.

| Component | Evidence and limits |
| --- | --- |
| Local editor, JSON import/export, CLI | Available offline. Tested with synthetic input. |
| Core, DNS and failover | The underlying lab version ran in isolated ARM64 Linux guests. Checked DNS is opt-in. The translated build needs fresh integration tests. |
| Hardware target | One primary XT12, Merlin 3006.102.10 layout, IPv4. No physical model is qualified. No firmware, SDK, node changes or radio tuning. |
| Privacy boundary | Shared addresses, cached answers, alternate DNS, IPv6 and lost filter state can defeat domain policy. A VPN change can interrupt existing flows. |

## Develop

Use Go 1.27.5, Python 3.12 and Node.js 24 on PATH. The standard checks use no external Go or npm packages. Run `python3 -B tools/check.py` (on Windows, `python -B tools/check.py`). This tests the host code and builds the Linux ARM64 executable under `out/`.

- [Build, test and reproduce the lab package](docs/development.md)
- [Follow a policy from JSON to the forwarding path](docs/architecture.md)
- [Understand lab evidence, failure cases and recovery](docs/limitations.md)
- [Contribute a regression test](CONTRIBUTING.md) · [Report a security concern](SECURITY.md)
- [Changes](CHANGELOG.md) · [Roadmap](ROADMAP.md)

## Common questions

**Why did the store use WAN?** Lower priority numbers win. The specific exception at 10 takes precedence over the domain group at 20. See the [policy reference and error codes](docs/policy.md).

**Why is the editor trying to get status?** Use a local `file:` URL. An HTTP server selects the managed interface. The offline editor does not need a web server.

**Does a passing policy mean traffic is protected?** No. A rule can be valid while the network lacks matching DNS state, a working route or a filter. See [failure cases and draft recovery](docs/limitations.md).

## License

Copyright © 2026–2027 armanfightman. Original project materials are licensed under [BSD-3-Clause](LICENSE). The QR decoder and other third-party components retain their [own notices](THIRD_PARTY_NOTICES.md).
