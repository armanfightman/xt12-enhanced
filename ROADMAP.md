# Qualification roadmap

| Work | Evidence needed before proceeding |
| --- | --- |
| Reproduce the preview | Repeat the local Windows evidence on a separate Linux host. Compare the ARM64 output and document any toolchain differences. |
| Bound DNS costs | Repeat concurrent cold and warm queries while changing policy, saturating sets and restarting the worker. Record failures and full-transfer latency in both directions. |
| Check failure containment | Observe actual egress during resolver loss, filter replacement, volatile storage loss and cold boot. Document every interval with an unknown or direct exit. |
| Establish a hardware baseline | Separately authorized isolated XT12 tests, a verified return path and a successful recovery exercise before evaluating the add-on. |
| Evaluate daily use | Measure storage headroom, acceleration, temperature and sustained traffic. Verify mesh recovery, roaming and extended operation independently. |

IPv6, additional tunnel engines and other router models need their own designs and acceptance tests. No delivery dates are promised.
