"""Offline checker for one isolated XT12 measurement series. Never contacts a device."""
import argparse
import csv
from fractions import Fraction
from itertools import product
from pathlib import Path
import re
from statistics import median
import sys

PATHS = ("wan", "wg", "lan")
KEY = "path profile direction run".split()
VALUES = ("seconds mbps idle_p95_ms load_p95_ms sent lost temp_c cpu_pct rss_kib "
          "available_kib jffs_free_kib accelerated path_ok leaks stable").split()
FIELDS = KEY + VALUES
NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,11})(?:\.[0-9]{1,6})?")
COUNT = set(VALUES) - {"mbps", "idle_p95_ms", "load_p95_ms", "cpu_pct", "temp_c"}


def profiles(path):
    # The empty policy sends no traffic to WG. Never count that as a WG sample.
    return ("asus", "merlin") + (() if path == "wg" else ("empty",)) + ("home", "split", "max")


def keys(path):
    return product([path], profiles(path), ("up", "down"), "12345")


def template(path):
    yield FIELDS
    for key in keys(path):
        yield [*key, *([""] * len(VALUES))]


def measurements(raw):
    if any(not NUMBER.fullmatch(s) for s in raw):
        raise ValueError
    v = dict(zip(VALUES, map(Fraction, raw), strict=True))
    if (any(v[k].denominator != 1 for k in COUNT)
            or any(v[k] > 1 for k in ("path_ok", "stable", "accelerated"))
            or v["seconds"] != 60 or v["sent"] < 1000 or v["lost"] >= v["sent"]
            or not v["available_kib"] or not v["jffs_free_kib"] or not v["rss_kib"]
            or v["cpu_pct"] > 100 or v["temp_c"] == 0
            or not v["idle_p95_ms"] or not v["load_p95_ms"]):
        raise ValueError
    v["loss_pp"] = 100 * v["lost"] / v["sent"]
    return v


def compare(baseline, candidate):
    issues = []
    if 100 * candidate["mbps"] < 95 * baseline["mbps"]:
        issues.append("rate")
    for k in ("idle_p95_ms", "load_p95_ms"):
        if candidate[k] - baseline[k] > max(2, baseline[k] / 10):
            issues.append(k)
    if candidate["loss_pp"] - baseline["loss_pp"] > Fraction(1, 10):
        issues.append("loss")
    if candidate["temp_c"] - baseline["temp_c"] > 5:
        issues.append("temperature")
    return issues


def relative(rows, emit=print):
    """Check hard faults before accepting a trial. Never echo user input."""
    failed, blocked = False, False
    data, seen, peaks, low, ambiguous = {}, set(), {}, {}, set()
    path = None
    try:
        if next(rows, []) != FIELDS:
            return "BLOCKED"
        for line, row in enumerate(rows, 2):
            # A duplicate, a short row or an extra line must not hide an outage.
            for field in ("path_ok", "leaks", "stable", "mbps"):
                i = FIELDS.index(field)
                if i < len(row) and NUMBER.fullmatch(row[i]):
                    value = Fraction(row[i])
                    if (field == "leaks" and value > 0) or (field != "leaks" and value == 0):
                        failed = True
                        emit("FAIL line", line, field)
            # Total loss leaves no p95. Inspect both counters before checking
            # completeness, even if a different copy of this run was valid.
            i, j = FIELDS.index("sent"), FIELDS.index("lost")
            if j < len(row) and NUMBER.fullmatch(row[i]) and NUMBER.fullmatch(row[j]):
                sent, lost = Fraction(row[i]), Fraction(row[j])
                if sent.denominator == 1 and sent == lost > 0:
                    failed = True
                    emit("FAIL line", line, "all probes lost")
            if path is None and row and row[0] in PATHS:
                path = row[0]
                required = set(keys(path))
            key = tuple(row[:4])
            if not path or key not in required:
                blocked = True
                emit("BLOCKED invalid trial at line", line)
                continue
            if len(row) > FIELDS.index("temp_c") and NUMBER.fullmatch(row[FIELDS.index("temp_c")]):
                peaks[key] = max(peaks.get(key, 0), Fraction(row[FIELDS.index("temp_c")]))
            if len(row) != len(FIELDS) or key in seen:
                blocked = True
                emit("BLOCKED incomplete or duplicate trial at line", line)
            seen.add(key)
            if len(row) != len(FIELDS):
                continue
            if not any(row[4:]):
                continue
            try:
                trial = measurements(row[4:])
                low[key] = min(low.get(key, trial["temp_c"]), trial["temp_c"])
                if data.setdefault(key, trial) != trial:
                    ambiguous.add(key)
            except ValueError:
                blocked = True
                emit("BLOCKED", *key, "invalid or partial trial")
    except (ValueError, csv.Error, OSError):
        blocked = True
        emit("BLOCKED malformed input")

    # No order-dependent choice between two distinct readings of one
    # measurement. Hard faults and observed temperature extremes still count.
    for key in ambiguous:
        del data[key]
    if path and seen != required:
        blocked = True
    if path and not data and not failed and not blocked:
        return "NOT TESTED"
    if not path:
        return "FAIL" if failed else "BLOCKED"
    for direction in ("up", "down"):
        summaries = {}
        for profile in profiles(path):
            order = [(path, profile, direction, i) for i in "12345"]
            group = [data[k] for k in order if k in data]
            for ref in ("asus", "merlin"):
                if profile == ref or (profile == "asus" and ref == "merlin"):
                    continue
                for _, _, _, run in order:
                    base = low.get((path, ref, direction, run))
                    if not base:
                        continue
                    if peaks.get((path, profile, direction, run), 0) > base + 5:
                        failed = True
                        emit("FAIL", ref, "->", profile, direction, run, "temperature peak")
            if len(group) < 5:
                blocked = True
                emit("BLOCKED", profile, direction, len(group), "/ 5")
                continue
            m = {k: median(r[k] for r in group) for k in group[0]}
            speeds = [float(r["mbps"]) for r in group]
            emit(profile, direction, "Mbps min/median/max",
                 *(round(f(speeds), 3) for f in (min, median, max)),
                 "idle/load ms, loss pp, temp C, cpu %, RSS/free/JFFS KiB",
                 *(round(float(m[k]), 6) for k in ("idle_p95_ms", "load_p95_ms", "loss_pp",
                                                  "temp_c", "cpu_pct", "rss_kib", "available_kib", "jffs_free_kib")))
            for k in ("sent", "accelerated"):
                if len({r[k] for r in group}) != 1:
                    blocked = True
                    emit("BLOCKED", profile, direction, "mixed", k)
            for k, limit in (("mbps", m["mbps"] / 10), ("loss_pp", Fraction(1, 10)), ("temp_c", 5),
                             ("idle_p95_ms", max(2, m["idle_p95_ms"] / 10)),
                             ("load_p95_ms", max(2, m["load_p95_ms"] / 10))):
                vals = [r[k] for r in group]
                if max(vals) - min(vals) > limit:
                    blocked = True
                    emit("BLOCKED", profile, direction, "spread", k)
            for k, sign in (("rss_kib", 1), ("available_kib", -1), ("jffs_free_kib", -1)):
                diff = [sign * (b[k] - a[k]) for a, b in zip(group, group[1:])]
                if min(diff) >= 0 and sum(x > 0 for x in diff) >= 3:
                    blocked = True
                    emit("BLOCKED", profile, direction, "resource trend", k)
            for ref in ("asus", "merlin"):
                if ref not in summaries:
                    continue
                baseline = summaries[ref]
                for k in ("sent", "accelerated"):
                    if m[k] != baseline[k]:
                        blocked = True
                        emit("BLOCKED", ref, "->", profile, direction, "change", k)
                issues = compare(baseline, m)
                if baseline["mbps"]:
                    emit(ref, "->", profile, direction, "delta %",
                         round(float(100 * (m["mbps"] / baseline["mbps"] - 1)), 4))
                    base_runs = [data[(path, ref, direction, i)] for i in "12345"]
                    if all(r["mbps"] for r in base_runs):
                        paired = median(b["mbps"] / a["mbps"] for a, b in zip(base_runs, group))
                        emit(ref, "->", profile, direction, "paired median delta %", round(float(100*(paired-1)), 4))
                        if paired < Fraction(95, 100) and "rate" not in issues:
                            blocked = True
                            emit("BLOCKED", ref, "->", profile, direction, "paired rate")
                if issues:
                    failed = True
                    emit("FAIL", ref, "->", profile, direction, *issues)
            summaries[profile] = m
    return "FAIL" if failed else "BLOCKED" if blocked else "PASS"


# Wired IPv4, MTU 1500. RFC 6349 gives 949.2 Mbit/s TCP at 1 Gbit/s.
# Apply the project's 5% allowance once, separately from relative changes.
WIRED_MBPS = Fraction("949.2") * Fraction(95, 100)
# Conservative *test* brake, not an operating rating. BCM thermal trip 2
# for a four-core system is 115 C minus 5 C hysteresis in the pinned tree.
# The actual zone and an earlier local stop point must also be verified.
LAB_STOP_C = 110
# Two measured peak imports (lab.6), rounded up per process to 16 MiB.
RAM_RESERVE = 2 * 16384
# Two 4 MiB ELF slots plus the installer's 2 MiB staging allowance.
JFFS_RESERVE = 2 * 4096 + 2048


def absolute(rows, emit, ambient=None, cpu_stop=None, wg_min=None):
    """Report observed hazards even when the comparative series is incomplete."""
    failed, blocked, samples = False, False, False
    if not rows or rows[0] != FIELDS:
        return "BLOCKED"
    for line, row in enumerate(rows[1:], 2):
        if not any(row[len(KEY):]):
            continue
        samples = True
        fields = dict(zip(FIELDS, row))
        sent, lost = (fields.get(k, "") for k in ("sent", "lost"))
        if not (NUMBER.fullmatch(sent) and NUMBER.fullmatch(lost) and Fraction(sent) >= 1000):
            blocked = True
        elif Fraction(lost) * 1000 > Fraction(sent):
            # Apply the existing 0.1 percentage-point loss budget to an
            # isolated link with zero loss as the absolute reference.
            failed = True
            emit("FAIL absolute line", line, "loss")
        for field in ("mbps", "available_kib", "jffs_free_kib", "temp_c"):
            raw = fields.get(field, "")
            if not NUMBER.fullmatch(raw):
                blocked = True
                continue
            value = Fraction(raw)
            if field == "temp_c":
                bad = value >= LAB_STOP_C or (cpu_stop is not None and value >= cpu_stop)
                if value == 0:
                    blocked = True
            elif field == "mbps":
                floor = wg_min if fields.get("path") == "wg" else WIRED_MBPS
                if floor is None:
                    blocked = True
                bad = value == 0 or (floor is not None and value < floor)
            elif field == "available_kib":
                bad = value < RAM_RESERVE
            else:
                bad = value < JFFS_RESERVE
            if bad:
                failed = True
                emit("FAIL absolute line", line, field)
    if not samples:
        return "NOT TESTED"
    if ambient is None or cpu_stop is None:
        emit("BLOCKED verify ambient range and local sensor stop before testing")
        blocked = True
    if ambient is not None:
        lo, hi = ambient
        if lo > hi:
            blocked = True
        if lo < 0 or hi > 40:
            emit("FAIL ambient outside XT12 operating range")
            failed = True
    if cpu_stop is not None and not 0 < cpu_stop < LAB_STOP_C:
        emit("BLOCKED invalid local temperature stop")
        blocked = True
    if rows[1] and rows[1][0] == "wg" and (wg_min is None or wg_min <= 0):
        emit("BLOCKED missing VPN service requirement")
        blocked = True
    return "FAIL" if failed else "BLOCKED" if blocked else "PASS"


def evaluate(rows, emit=print, **limits):
    records = []
    malformed = False
    try:
        records.extend(rows)
    except (ValueError, csv.Error, OSError):
        malformed = True
    rel = relative(iter(records), emit)
    absolute_status = absolute(records, emit, **limits)
    if malformed and rel != "FAIL":
        rel = "BLOCKED"
    if rel in ("BLOCKED", "NOT TESTED") and absolute_status == "PASS":
        absolute_status = "BLOCKED"
    emit("Relative comparisons", rel)
    emit("Absolute screening", absolute_status)
    if "FAIL" in (rel, absolute_status):
        return "FAIL"
    return rel if rel == absolute_status else "BLOCKED"


def absolute_tests(path):
    rows = list(template(path))
    for row in rows[1:]:
        row[4:] = "60 1000 2 30 10000 0 60 40 4000 300000 50000 1 1 0 1".split()
    good = dict(ambient=(20, 25), cpu_stop=85, wg_min=500)
    def check(sample, expected, **settings):
        if evaluate(iter(sample), lambda *args: None, **settings) != expected:
            raise SystemExit("FAIL absolute " + path + " " + expected)
    check(list(template(path)), "NOT TESTED")
    check(rows, "BLOCKED")
    check(rows, "PASS", **good)
    check(rows, "BLOCKED", **dict(good, cpu_stop=111))
    check(rows, "BLOCKED", **dict(good, cpu_stop=110))
    for value, expected in (("10", "PASS"), ("11", "FAIL"), ("9999", "FAIL")):
        sample = [r.copy() for r in rows]
        for r in sample[1:]:
            r[FIELDS.index("lost")] = value
        check(sample, expected, **good)
        if expected == "FAIL":
            check(rows + [sample[1][:FIELDS.index("lost")+1]], "FAIL", **good)
    check(rows, "FAIL", **dict(good, ambient=(0, 41)))
    check(rows, "BLOCKED", **dict(good, ambient=(26, 22)))
    if path == "wg":
        check(rows, "BLOCKED", ambient=(20, 25), cpu_stop=85)
    for field, safe, low in (("mbps", "500" if path == "wg" else "901.74", "100"),
                             ("available_kib", str(RAM_RESERVE), "1"),
                             ("jffs_free_kib", str(JFFS_RESERVE), "1"),
                             ("temp_c", "84.99", "120")):
        for value, expected in ((safe, "PASS"), (low, "FAIL")):
            sample = [r.copy() for r in rows]
            for row in sample[1:]:
                row[FIELDS.index(field)] = value
            if relative(iter(sample), lambda *args: None) != "PASS":
                raise SystemExit("FAIL equal baselines")
            check(sample, expected, **good)
            if expected == "FAIL":
                check(rows + [sample[1][0:FIELDS.index(field)+1]], "FAIL", **good)
                if field != "mbps" or path != "wg":
                    check(sample, "FAIL")
    check(rows, "FAIL", **dict(good, cpu_stop=60))
    print("PASS absolute", path, "equal baselines, peaks, truncated duplicate, reserves, absolute loss, invalid stop and missing evidence")


def self_test():
    def check(sample, expected):
        if relative(iter(sample), lambda *args: None) != expected:
            raise SystemExit("FAIL self-test " + expected)

    for path in PATHS:
        rows = list(template(path))
        absolute_tests(path)
        check(rows, "NOT TESTED")
        check([FIELDS], "BLOCKED")
        for r in rows[1:]:
            r[4:] = "60 1000 2 30 10000 0 60 40 4000 300000 50000 1 1 0 1".split()
        check(rows, "PASS")
        check(rows[:-1], "BLOCKED")
        check(rows[:-1] + [rows[1]], "BLOCKED")
        for field, value in (("path", "other"), ("seconds", "59"), ("mbps", "NaN"),
                             ("sent", "999"), ("lost", "10001"), ("available_kib", "0"), ("jffs_free_kib", "0"), ("cpu_pct", "-1"),
                             ("path_ok", "2"), ("rss_kib", "1.5"), ("temp_c", "")):
            bad = rows[-1].copy()
            bad[FIELDS.index(field)] = value
            check(rows[:-1] + [bad], "BLOCKED")
        for field, value in (("path_ok", "0"), ("leaks", "1"), ("stable", "0"), ("mbps", "0"),
                             ("accelerated", "0")):
            bad = rows[1].copy()
            bad[FIELDS.index(field)] = value
            check([rows[0], bad] + rows[2:-1], "BLOCKED" if field in ("accelerated", "sent") else "FAIL")
        for field, limit, over in (("mbps", "950", "949.999"), ("temp_c", "65", "65.01"),
                                   ("idle_p95_ms", "4", "4.01"), ("load_p95_ms", "33", "33.01"),
                                   ("lost", "10", "11"), ("accelerated", "1", "0"), ("sent", "10000", "9999")):
            for value, outcome in ((limit, "PASS"), (over, "BLOCKED" if field in ("accelerated", "sent") else "FAIL")):
                copy = [r.copy() for r in rows]
                for r in copy[-5:]:
                    r[FIELDS.index(field)] = value
                check(copy, outcome)
        check([rows[0], rows[1], rows[-1]], "BLOCKED")
        incomplete = list(template(path))
        incomplete[-1][FIELDS.index("leaks")] = "1"
        check(incomplete, "FAIL")
        for ref, core, expected in ((800, 800, "FAIL"), (960, 920, "FAIL"), (1100, 1000, "FAIL"),
                                    (950, 950, "PASS")):
            copy = [r.copy() for r in rows]
            for r in copy[1:]:
                if r[1] != "asus":
                    r[5] = str(ref if r[1] == "merlin" else core)
            check(copy, expected)
        for k, seq, outcome in (("temp_c", [60, 60, 66, 60, 60], "FAIL"),
                                ("mbps", [1000, 700, 1000, 1000, 1000], "BLOCKED"),
                                ("available_kib", [100, 99, 98, 97, 96], "BLOCKED"),
                                ("jffs_free_kib", [100, 99, 98, 98, 96], "BLOCKED"),
                                ("rss_kib", [1, 2, 3, 4, 5], "BLOCKED")):
            copy = [r.copy() for r in rows]
            for r, v in zip(copy[-5:], seq):
                r[FIELDS.index(k)] = str(v)
            check([copy[0], *reversed(copy[1:])], outcome)
        copy = [r.copy() for r in rows]
        for r in copy[1:]:
            if r[1] == "asus":
                r[FIELDS.index("accelerated")] = "0"
        check(copy, "BLOCKED")
        for field in ("leaks", "path_ok", "stable", "lost", "temp_c"):
            extra = rows[-1].copy()
            extra[FIELDS.index(field)] = {"leaks": "1", "temp_c": "66", "lost": "10000"}.get(field, "0")
            if field == "lost":
                extra[FIELDS.index("load_p95_ms")] = ""
                check([FIELDS, extra[:FIELDS.index("lost") + 1]], "FAIL")
                check([FIELDS, extra, *rows[1:]], "FAIL")
            check(rows + [extra], "FAIL")
            if field != "stable":
                check(rows[:-1] + [extra[:-1]], "FAIL")
        check(rows[:-2] + [extra], "FAIL")
        check(rows[:2] + rows[3:-1] + [extra], "FAIL")
        copy = [r.copy() for r in rows]
        for r in copy[11:14]:
            r[5] = "940"
        for duplicate in ([rows[11], *copy[1:]], [*copy[1:], rows[11]]):
            check([FIELDS, *duplicate], "BLOCKED")
        copy = [r.copy() for r in rows]
        copy[11][FIELDS.index("temp_c")] = "66"
        duplicate = copy[1].copy()
        duplicate[FIELDS.index("temp_c")] = "65"
        check([copy[0], duplicate, *copy[1:]], "FAIL")
        check([*copy, duplicate], "FAIL")
        blank = list(template(path))[1]
        for field, value in (("temp_c", "66"), ("mbps", "800")):
            copy = [r.copy() for r in rows]
            for r in copy[11:16]:
                r[FIELDS.index(field)] = value
            check([copy[0], blank, *copy[1:]], "FAIL")
            check([*copy, blank], "FAIL")
        copy = [r.copy() for r in rows]
        for r, value in zip(copy[1:6], (1000, 1000, 950, 950, 950)):
            r[5] = str(value)
        for r, value in zip(copy[11:16], (949, 949, 900, 960, 960)):
            r[5] = str(value)
        check(copy, "BLOCKED")
        print("PASS ASUS -> Merlin -> Core and ASUS -> Core, peaks, trends, duplicates, total loss", path)
        print("PASS synthetic", path, len(rows) - 1, "trials, incomplete, malformed, thresholds and faults")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--template", choices=PATHS)
    mode.add_argument("--check", type=Path)
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--ambient-c", type=Fraction, nargs=2, metavar=("MIN", "MAX"))
    parser.add_argument("--cpu-stop-c", type=Fraction, help="verified local stop, strictly below laboratory ceiling")
    parser.add_argument("--wg-min-mbps", type=Fraction, help="owner-defined VPN service minimum")
    args = parser.parse_args()
    if args.template:
        csv.writer(sys.stdout, lineterminator="\n").writerows(template(args.template))
    elif args.self_test:
        self_test()
    else:
        status = "BLOCKED"
        try:
            if args.check.is_file() and args.check.stat().st_size <= 65536:
                with args.check.open(encoding="utf-8-sig", newline="") as src:
                    status = evaluate(csv.reader(src, strict=True), ambient=args.ambient_c,
                                      cpu_stop=args.cpu_stop_c, wg_min=args.wg_min_mbps)
        except OSError:
            pass
        print(status, "measurement series only")
        raise SystemExit({"PASS": 0, "FAIL": 1, "BLOCKED": 2, "NOT TESTED": 3}[status])


if __name__ == "__main__":
    main()
