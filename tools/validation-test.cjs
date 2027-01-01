"use strict";

// Generate each input once and run the real offline importer. Go consumes
// exactly these documents in TestPolicyParity and checks canonical output.
const { readFileSync } = require("node:fs");
const { runInNewContext } = require("node:vm");
const validate = runInNewContext(
  readFileSync("web/policy.js", "utf8") + "\n(raw) => json(parsePolicy(raw))",
  { TextEncoder },
);
const base = {
  version: 1,
  groups: [{ id: "g1", name: "Café 1", domains: ["Z.Video.example.", "video.example"] }],
  devices: [{ id: "g1", name: "Displays", addresses: ["192.168.10.2", "192.168.10.10"] }],
  checkedDNS: false,
  connections: [{ id: "channel", slot: "wgc1", name: "Primary", enabled: true }],
  rules: [
    { id: "r1", priority: 12, enabled: true, source: "192.168.10.2", target: "@g1",
      via: "channel", backup: "wgc2", fallback: "block" },
    { id: "r2", priority: 1, enabled: true, target: "Shop.Video.Example.", via: "wan", fallback: "wan" },
  ],
};
const cases = [];
function check(name, valid, input) {
  const raw = typeof input === "string" ? input : JSON.stringify(input);
  let normalized = "";
  try {
    normalized = validate(raw);
  } catch (e) {
    // Surface JavaScript defects; do not let an unexpected runtime exception
    // stand in for a valid rejection.
    if (!["SyntaxError", "Error"].includes(e.name)) throw e;
  }
  cases.push({ name, raw, valid, normalized });
}
const mutate = (name, valid, fn) => {
  const c = structuredClone(base);
  fn(c);
  check(name, valid, c);
};
check("empty", true, { version: 1, groups: [], rules: [] });
check("named", true, base);
for (const name of ["empty", "minimal", "streaming"])
  check("example-" + name, true, readFileSync("examples/" + name + ".json", "utf8"));
check("explicit-empty-source", true, {...base, rules: [{...base.rules[0], source: ""}]});
check("empty-source-wildcard", false, {...base, rules: [{...base.rules[0], source: "", target: "*"}]});
check("same-physical-backup", false, {...base, rules: [{...base.rules[0], backup: "wgc1"}]});
check("disabled-binding-direct-slot", false, {...base,
  connections: [{...base.connections[0], enabled: false}],
  rules: [{...base.rules[0], via: "wgc1"}]});
const raw = JSON.stringify(base);
for (const [label, invalid] of [
  ["duplicate-escaped", raw.replace('"id"', '"\\u0069d":"other","id"')],
  ["duplicate", raw.replace('"priority"', '"priority":23,"priority"')],
  ["case", raw.replace('"slot"', '"Slot"')],
  ["fraction", raw.replace('"version":1', '"version":1.0')],
  ["exponent", raw.replace('"priority":12', '"priority":12e0')],
  ["trailing", raw + "{}"],
  ["bom", "\uFEFF" + raw],
  ["malformed", raw.slice(0, -1)],
  ["oversize", raw.padEnd(32769)],
  ["prototype", raw.replace("{", '{"__proto__":{},')],
  ["duplicate-addresses", raw.replace('"addresses"', '"addresses":[],"addresses"')],
  ["duplicate-checked", raw.replace('"checkedDNS"', '"checkedDNS":true,"checkedDNS"')],
]) check(label, false, invalid);
check("full-wire", true, raw + " ".repeat(32768 - Buffer.byteLength(raw)));
check("utf8-over", false, raw.padEnd(32768));
for (const part of ["config", "connections", "rules", "groups", "devices"]) {
  const node = (c) => (part === "config" ? c : c[part][0]);
  mutate(part + "-extra", false, (c) => node(c).unknown = "x");
  for (const [key, good] of Object.entries(node(base))) {
    const optional = ["source", "backup", "devices", "checkedDNS"].includes(key) ||
      key === "name" && part === "groups";
    mutate(part + "." + key + "-missing", optional, (c) => delete node(c)[key]);
    const values = [null, {}, [], [good], false, 1, ""];
    for (const [i, bad] of values.entries()) {
      if (typeof bad === typeof good && !Array.isArray(good) && bad !== null && bad !== "") continue;
      const valid = key === "source" && bad === "" ||
        ["rules", "devices"].includes(key) && Array.isArray(bad) && !bad.length;
      mutate(part + "." + key + "-type-" + i, valid, (c) => node(c)[key] = bad);
    }
  }
}
const rule = (name, valid, fields) => mutate(name, valid, (c) => Object.assign(c.rules[0], fields));
rule("direct-backup", true, { via: "wgc1" });
rule("array-backup-direct", false, { via: "wgc1", backup: ["wgc2"] });
rule("array-same-slot", false, { via: "wgc1", backup: ["wgc1"] });
rule("same-slot", false, { via: "wgc1", backup: "channel" });
rule("backup-fail-open", false, { fallback: "wan" });
rule("device-default", true, { target: "*" });
rule("group-default", true, { source: "@g1", target: "*" });
rule("group-public-address", true, { source: "@g1", target: "11.1.1.0/24" });
rule("group-no-wan-default", false, { source: "@g1", target: "*", via: "wan", fallback: "wan", backup: undefined });
rule("group-no-open-default", false, { source: "@g1", target: "*", fallback: "wan", backup: undefined });
rule("group-direct", true, { source: "@g1", via: "wan", fallback: "wan", backup: undefined });
rule("group-disabled-missing", false, { source: "@missing", enabled: false });
rule("group-array-source", false, { source: ["@g1"] });
rule("group-case", false, { source: "@G1" });
mutate("checked-group", true, (c) => { c.checkedDNS = true; c.rules[0].source = "@g1"; });
mutate("checked-string", false, (c) => c.checkedDNS = "true");
mutate("source-is-not-domain-group", false, (c) => {
  delete c.devices;
  c.rules[0].source = "@g1";
});
mutate("target-is-not-device-group", false, (c) => c.groups = []);
rule("source-less", false, { target: "*", source: "" });
rule("public-source", false, { source: "11.1.1.1" });
rule("leading-zero", false, { source: "10.0.0.01" });
rule("priority-low", true, { priority: 2 });
rule("priority-high", true, { priority: 9999 });
rule("priority-collision", false, { priority: 1 });
rule("priority-over", false, { priority: 10000 });
rule("duplicate-id", false, { id: "r2" });
for (const target of ["8.0.0.0/8", "11.0.1.0/24", "11.2.3.4/32", "11.2.3.4", "xn--a.example", "a".repeat(63) + ".example"])
  rule("allow-" + target, true, { target });
for (const target of ["@unknown", "router.asus.com", "x.local", "a.home.arpa", "x.lan", "x.internal",
  "x.123", "x..example", "café.example", "0.0.0.0/0", "224.0.0.1", "127.1.1.1", "100.64.0.1",
  "192.0.0.0/8", "172.16.0.1", "192.88.99.0/24", "10.2.3.4", "11.2.3.4/16", "11.0.0.0/08",
  "::1", "a".repeat(64) + ".example"])
  rule("deny-" + target, false, { target });
mutate("reserved-id", false, (c) => c.connections[0].id = "wGc6");
mutate("disabled-indirect", false, (c) => c.connections[0].enabled = false);
mutate("disabled-direct", false, (c) => {
  c.connections[0].enabled = false;
  c.rules[0].via = "wgc1";
});
mutate("disabled-both", true, (c) => c.rules[0].enabled = c.connections[0].enabled = false);
mutate("unicode-ok", true, (c) => c.groups[0].name = "É".repeat(48));
mutate("unicode-long", false, (c) => c.groups[0].name = "É".repeat(49));
mutate("duplicate-domain", false, (c) => c.groups[0].domains.push("Video.example."));
mutate("duplicate-device-group", false, (c) => c.devices.push(c.devices[0]));
mutate("device-id-invalid", false, (c) => c.devices[0].id = "@g1");
mutate("device-name-size", true, (c) => c.devices[0].name = "É".repeat(48));
mutate("device-name-long", false, (c) => c.devices[0].name = "É".repeat(49));
mutate("device-name-tag", false, (c) => c.devices[0].name = "<script>");
mutate("device-name-spaces", false, (c) => c.devices[0].name = " Space");
mutate("device-unused-invalid", false, (c) => c.devices[0].addresses.push("192.168.10.2"));
mutate("devices-ranges", true, (c) => c.devices[0].addresses = ["10.0.0.2", "172.16.0.8", "172.31.0.3"]);
for (const [i, ip] of [null, ["10.0.0.1"], "11.1.1.1", "10.0.0.01", "172.32.0.1", "10.0.0.1/32",
  "100.64.0.1", "::ffff:10.0.0.1", " 192.168.0.1"].entries())
  mutate("device-bad-ip-" + i, false, (c) => c.devices[0].addresses = [ip]);
const members = (n, k = 0) => Array.from({ length: n }, (_, i) => "10.0." + k + "." + (i + 1));
for (const n of [16, 17])
  mutate("members-" + n, n === 16, (c) => c.devices[0].addresses = members(n));
for (const n of [48, 49])
  mutate("devices-" + n, n === 48, (c) => c.devices =
    Array.from({ length: n }, (_, i) => ({ ...c.devices[0], id: "d" + i })));
for (const enabled of [false, true])
  mutate("match-limit-" + enabled, !enabled, (c) => {
    c.devices[0].addresses = members(16);
    c.rules = Array.from({ length: 6 }, (_, i) => ({
      ...base.rules[0], source: "@g1", priority: i + 1, id: "block" + i,
    }));
    c.rules.push({ ...base.rules[1], priority: 7, enabled });
  });
for (const n of [15, 16])
  mutate("group-history-" + n, n === 15, (c) => {
    c.devices[0].addresses = members(16);
    c.devices.push({ id: "other", name: "Displays", addresses: members(n, 1) });
    c.rules[0].source = "@g1";
    c.rules[1].target = "other.example";
    c.rules.push({ ...c.rules[0], source: "@other", priority: 20, id: "other" });
  });
for (const boundary of [false, true])
  mutate("group-history-boundary-" + boundary, !boundary, (c) => {
    c.devices[0].addresses = members(16);
    c.rules[0].source = "@g1";
    c.rules[1].enabled = boundary;
    c.rules[1].priority = 15;
    c.rules.push({ ...c.rules[0], priority: 20, id: "other" });
  });
for (const n of [200, 300])
  mutate("group-dns-bytes-" + n, n === 200, (c) => {
    c.groups[0].domains = Array.from({ length: n }, (_, i) => i + ".example");
    c.devices[0].addresses = members(16);
    c.rules[0].source = "@g1";
  });
for (const n of [512, 513])
  mutate("domains-" + n, n === 512, (c) => c.groups[0].domains = Array.from({ length: n - 1 }, (_, i) => i + ".example"));
for (const n of [96, 97])
  mutate("rules-" + n, n === 96, (c) => c.rules = Array.from({ length: n },
    (_, i) => ({ ...base.rules[0], id: "rule" + i, priority: i + 1 })));
for (const n of [48, 49])
  mutate("groups-" + n, n === 48, (c) => c.groups = Array.from({ length: n },
    (_, i) => ({ id: "g" + i, domains: [i + ".example"] })));
for (const n of [16, 17]) {
  const c = { version: 1, rules: [], groups: [] };
  for (let i = 0; i < n; i++) {
    c.groups.push({ id: "g" + i, domains: ["same.example", i + ".example"] });
    c.rules.push({ ...base.rules[1], id: "r" + i, target: "@g" + i, priority: i + 1 });
  }
  check("dns-depth-" + n, n === 16, c);
}
if (process.argv[2] === "--json") process.stdout.write(JSON.stringify(cases));
else {
  for (const t of cases) if (t.valid !== !!t.normalized) throw Error(t.name);
  console.log("PASS browser policy corpus", cases.length);
}
