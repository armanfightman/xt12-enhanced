// Run the opt-in Go fixture with a disposable CA and a local Node TLS client.
"use strict";
const {spawn} = require("node:child_process");
const {once} = require("node:events");
const {createInterface} = require("node:readline");
const {readFileSync} = require("node:fs");
const {join, resolve} = require("node:path");
const https = require("node:https");
const assert = require("node:assert/strict");

async function check() {
  const proc = spawn(resolve(process.argv[2]), ["-test.run=^TestBrowserContract$", "-test.timeout=30s"], {
    env: {...process.env, XT12E_BROWSER_PIPE: "1", XT12E_BROWSER_SESSION: "0"},
    stdio: ["pipe", "pipe", "inherit"],
  });
  const done = once(proc, "close");
  const lines = createInterface({input: proc.stdout});
  try {
    const first = await lines[Symbol.asyncIterator]().next();
    assert.ok(!first.done, "fixture did not start");
    const {dir, origin, transport} = JSON.parse(first.value);
    assert.match(origin, /^https:\/\/127\.0\.0\.1:[0-9]+$/);
    assert.equal(transport, "in-memory");
    const options = {agent: false, minVersion: "TLSv1.3", rejectUnauthorized: true,
      ca: readFileSync(join(dir, "ca")), cert: readFileSync(join(dir, "cert")),
      key: readFileSync(join(dir, "key"))};
    async function get(path, headers) {
      const res = await new Promise((ok, fail) => {
        const req = https.get(origin + path, {...options, headers}, ok).on("error", fail);
        req.setTimeout(5000, () => req.destroy(new Error("loopback timeout")));
      });
      assert.equal(res.statusCode, 200);
      assert.equal(res.headers["cache-control"], "no-store");
      const data = [];
      for await (const chunk of res) data.push(chunk);
      return Buffer.concat(data).toString("utf8");
    }
    const page = await get("/", {"Sec-Fetch-Site":"none", "Sec-Fetch-Mode":"navigate"});
    assert.ok(page.includes("XT12 Enhanced") && page.includes("xt12ReadQR"));
    const status = JSON.parse(await get("/user/xt12e-status.json",
      {"Sec-Fetch-Site":"same-origin", "Sec-Fetch-Dest":"empty"}));
    assert.equal(status.verified, true);
    assert.equal(status.version, readFileSync("control.go","utf8").match(/^const version = "([^"]+)"/m)[1]);
  } finally {
    proc.stdin.end();
    lines.close();
    assert.equal((await done)[0], 0);
  }
  console.log("PASS TestBrowserContract via loopback mTLS and in-memory Core");
}
check().catch(e => {
  console.error("Console fixture failed", e.code || e.name);
  process.exitCode = 1;
});
