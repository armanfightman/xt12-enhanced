"use strict";

// An offline draft can give feedback but cannot authorize a write. The
// server re-parses the wire document. TestPolicyParity checks both parsers.
const CONFIG_LIMIT = 32768,
  DOMAIN_LIMIT = 512,
  MATCH_LIMIT = 96,
  idPattern = /^[a-z0-9][a-z0-9_-]{0,23}$/i;
const isSlot = (v) => typeof v === "string" && /^wgc[1-5]$/.test(v);
function resolveSlot(v, conns) {
  if (typeof v !== "string") return undefined;
  return isSlot(v) ? v : conns.find((p) => p.id === v)?.slot;
}
const bytes = (s) => new TextEncoder().encode(s).length;
function wire(c) {
  // Keep the same field order and optional fields as json.Marshal(Config).
  const x = {};
  if (c.connections?.length)
    x.connections = c.connections.map((p) => ({
      id: p.id,
      name: p.name,
      slot: p.slot,
      enabled: p.enabled,
    }));
  x.version = c.version;
  x.groups = c.groups.map((g) =>
    "name" in g ? { name: g.name, id: g.id, domains: g.domains } : { id: g.id, domains: g.domains },
  );
  if (c.devices?.length)
    x.devices = c.devices.map((g) => ({ id: g.id, name: g.name, addresses: g.addresses }));
  if (c.checkedDNS) x.checkedDNS = true;
  x.rules = c.rules.map((r) => {
    const y = { id: r.id, priority: r.priority, enabled: r.enabled };
    if (r.source) y.source = r.source;
    y.target = r.target;
    y.via = r.via;
    y.fallback = r.fallback;
    if (r.backup) y.backup = r.backup;
    return y;
  });
  return x;
}
const json = (c) => JSON.stringify(wire(c));
function object(v, keys) {
  if (!v || typeof v !== "object" || Array.isArray(v) || Object.keys(v).some((k) => !keys.includes(k)))
    throw Error("Unexpected JSON fields");
}
const validName = (s) =>
  typeof s === "string" &&
  Array.from(s).length >= 1 &&
  Array.from(s).length <= 48 &&
  s === s.trim() &&
  /^[\p{L}\p{Nd} ._()\-]+$/u.test(s);
const ipv4 = (s) =>
  typeof s === "string" &&
  s.split(".").length === 4 &&
  s.split(".").every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && +x < 256);
const privateIP = (s) => ipv4(s) && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(s);
const deviceGroup = (c, source) => c.devices?.find((g) => "@" + g.id === source);
// A general rule still occupies one match and one DNS history scope.
const sources = (c, r) => deviceGroup(c, r.source)?.addresses || [r.source || ""];
const matchCount = (c) => c.rules.reduce((n, r) => n + (r.enabled ? sources(c, r).length : 0), 0);
function dnsName(s) {
  if (typeof s !== "string" || /[^a-zA-Z0-9.\-]/.test(s)) return false;
  s = s.replace(/\.$/, "");
  const a = s.split(".");
  return (
    s.length <= 253 &&
    a.length > 1 &&
    /[a-z]/i.test(a.at(-1)) &&
    a.every((x) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(x)) &&
    !/(^|\.)(lan|local|localhost|internal|home\.arpa|in-addr\.arpa|ip6\.arpa|asusrouter\.com|router\.asus\.(com|net))$/i.test(
      s,
    )
  );
}
function address(s) {
  if (typeof s !== "string") return false;
  const [ip, bits = "32", extra] = s.split("/");
  if (!ipv4(ip) || extra !== undefined || !/^([89]|[12]\d|3[0-2])$/.test(bits)) return false;
  const n = ip.split(".").reduce((v, x) => v * 256 + Number(x), 0),
    size = 2 ** (32 - Number(bits));
  if (n % size !== 0) return false;
  return ![
    "0/8",
    "10/8",
    "100.64/10",
    "127/8",
    "169.254/16",
    "172.16/12",
    "192.0.0/24",
    "192.0.2/24",
    "192.88.99/24",
    "192.168/16",
    "198.18/15",
    "198.51.100/24",
    "203.0.113/24",
    "224/4",
    "240/4",
  ].some((range) => {
    const [digits, p] = range.split("/");
    const start = digits.split(".").reduce((v, x, i) => v + Number(x) * 256 ** (3 - i), 0);
    return n < start + 2 ** (32 - p) && start < n + size;
  });
}
function effectiveSuffixes(list) {
  const names = new Set(list);
  return list.filter((name) => {
    for (let i = name.indexOf("."); i >= 0; i = name.indexOf(".", i + 1))
      if (names.has(name.slice(i + 1))) return false;
    return true;
  });
}
function validate(c) {
  object(c, ["version", "groups", "devices", "checkedDNS", "connections", "rules"]);
  if (
    c.version !== 1 ||
    !Array.isArray(c.rules) ||
    !Array.isArray(c.groups) ||
    c.rules.length > 96 ||
    c.groups.length > 48
  )
    throw Error("Use version 1 with up to 96 rules and 48 domain groups");
  if ("devices" in c && (!Array.isArray(c.devices) || c.devices.length > 48))
    throw Error("Use up to 48 device groups");
  if ("checkedDNS" in c && typeof c.checkedDNS !== "boolean")
    throw Error("checkedDNS must be true or false");
  if ("connections" in c && (!Array.isArray(c.connections) || c.connections.length > 5))
    throw Error("Use up to five connections");
  const conns = c.connections || [];
  for (const items of [c.groups, c.devices || [], c.rules, conns]) {
    const seen = new Set();
    for (const x of items) {
      if (!x || typeof x.id !== "string" || !idPattern.test(x.id) || seen.has(x.id))
        throw Error("Enter a unique ID of up to 24 ASCII letters, digits, underscores or hyphens");
      seen.add(x.id);
    }
  }
  for (const g of c.devices || []) {
    object(g, ["id", "name", "addresses"]);
    if (!validName(g.name)) throw Error("Enter a device group name of 1 to 48 characters");
    if (!Array.isArray(g.addresses) || !g.addresses.length || g.addresses.length > 16 || !g.addresses.every(privateIP))
      throw Error("Use 1 to 16 private IPv4 addresses per group");
    if (new Set(g.addresses).size !== g.addresses.length) throw Error("Duplicate address in device group");
    g.addresses.sort();
  }
  const slots = new Set();
  for (const p of conns) {
    object(p, ["id", "name", "slot", "enabled"]);
    if (/^(wan|wgc[0-9]+)$/i.test(p.id)) throw Error("Reserved connection ID");
    if (!validName(p.name)) throw Error("Enter a connection name of 1 to 48 characters");
    if (!isSlot(p.slot) || slots.has(p.slot))
      throw Error("Choose an unused slot from wgc1 to wgc5");
    if (typeof p.enabled !== "boolean") throw Error("Check the connection state");
    slots.add(p.slot);
  }
  let domainCount = 0;
  for (const g of c.groups) {
    object(g, ["id", "name", "domains"]);
    if ("name" in g && !validName(g.name))
      throw Error("Use 1 to 48 characters without leading or trailing spaces for the group name");
    if (!Array.isArray(g.domains) || !g.domains.length || !g.domains.every(dnsName))
      throw Error("Check the domain list");
    g.domains = g.domains.map((x) => x.toLowerCase().replace(/\.$/, "")).sort();
    if (new Set(g.domains).size !== g.domains.length) throw Error("Duplicate domain in group");
    domainCount += g.domains.length;
  }
  const slotOf = (v) => resolveSlot(v, conns);
  const available = (v) => {
    const slot = slotOf(v),
      p = conns.find((x) => x.slot === slot);
    return !!slot && (!p || p.enabled);
  };
  const priorities = new Set();
  for (const r of c.rules) {
    object(r, ["id", "priority", "enabled", "source", "target", "via", "fallback", "backup"]);
    if (
      !Number.isInteger(r.priority) ||
      r.priority < 1 ||
      r.priority > 9999 ||
      priorities.has(r.priority)
    )
      throw Error("Use a unique priority from 1 to 9999");
    priorities.add(r.priority);
    if (
      typeof r.enabled !== "boolean" ||
      typeof r.via !== "string" ||
      !(r.via === "wan" || slotOf(r.via)) ||
      !["wan", "block"].includes(r.fallback) ||
      (r.via === "wan" && r.fallback !== "wan")
    )
      throw Error("Check the route and fallback action");
    if (r.enabled && r.via !== "wan" && !available(r.via))
      throw Error("An enabled rule refers to a disabled connection");
    if (
      "backup" in r &&
      (!slotOf(r.backup) ||
        r.via === "wan" ||
        r.fallback !== "block" ||
        slotOf(r.backup) === slotOf(r.via) ||
        (r.enabled && !available(r.backup)))
    )
      throw Error("Select a different available backup slot and block on failure");
    if ("source" in r && r.source !== "" && !privateIP(r.source) && !deviceGroup(c, r.source))
      throw Error("Use a private IPv4 address or an existing device group");
    if (r.target === "*" && (!r.source || r.via === "wan" || r.fallback !== "block"))
      throw Error("The wildcard requires a device or group, a VPN and blocking on failure");
    if (
      typeof r.target !== "string" ||
      !(
        r.target === "*" ||
        dnsName(r.target) ||
        address(r.target) ||
        c.groups.some((g) => "@" + g.id === r.target)
      )
    )
      throw Error("Check the domain, public address, subnet or group ID");
    if (dnsName(r.target)) {
      r.target = r.target.toLowerCase().replace(/\.$/, "");
      domainCount++;
    }
  }
  if (domainCount > DOMAIN_LIMIT)
    throw Error("Use up to 512 domains across all rules and groups, including disabled rules");
  if (matchCount(c) > MATCH_LIMIT)
    throw Error("More than 96 matches. Each address counts once per enabled rule that uses the group.");
  c.rules.sort((a, b) => a.priority - b.priority);
  const names = new Map();
  let boundary = "";
  for (const r of c.rules.filter((r) => r.enabled)) {
    const group = c.groups.find((g) => "@" + g.id === r.target),
      domains = group ? effectiveSuffixes(group.domains) : dnsName(r.target) ? [r.target] : [],
      set = domains.join("\0"),
      clients = sources(c, r);
    for (const name of domains) {
      if (!names.has(name)) names.set(name, new Set());
      names.get(name).add(set);
      if (r.via !== "wan" && r.fallback === "block")
        for (const ip of clients) names.get(name).add("#" + ip + "/" + boundary);
    }
    if (r.fallback === "wan") boundary = r.id;
  }
  let dnsBytes = 0;
  for (const name of names.keys()) {
    const sets = new Set();
    for (let suffix = name; suffix; ) {
      for (const set of names.get(suffix) || []) sets.add(set);
      const dot = suffix.indexOf(".");
      suffix = dot < 0 ? "" : suffix.slice(dot + 1);
    }
    if (sets.size > 32 || [...sets].filter((s) => !s.startsWith("#")).length > 16)
      throw Error("A name can use up to 16 rule sets and 32 sets including address history");
    dnsBytes += bytes("ipset=/" + name + "/") + sets.size * 21 + Math.max(0, sets.size - 1) + 1;
  }
  if (dnsBytes > 96 * 1024) throw Error("DNS list too large for active rules");
  if (bytes(json(c)) > CONFIG_LIMIT) throw Error("Policy exceeds 32768 bytes");
  return c;
}
// Inspect tokens before JSON.parse loses duplicate names and collapses
// 1.0 or 1e0 to integers. All numeric wire fields are integers in v1.
function readJSON(raw) {
  const stack = [];
  for (const token of raw.match(/"(?:[^"\\]|\\.)*"\s*:?|[{}]|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/g) || []) {
    if (token === "{") stack.push(new Set());
    else if (token === "}") stack.pop();
    else if (token.endsWith(":")) {
      const key = JSON.parse(token.slice(0, -1)),
        keys = stack.at(-1);
      if (!keys || keys.has(key)) throw Error("Duplicate JSON field");
      keys.add(key);
    } else if (!token.startsWith('"') && /[.eE]/.test(token))
      throw Error("Use integers without decimal points or exponents");
  }
  return JSON.parse(raw);
}
function parsePolicy(raw) {
  if (bytes(raw) > CONFIG_LIMIT) throw Error("File exceeds 32768 bytes");
  return validate(readJSON(raw));
}
