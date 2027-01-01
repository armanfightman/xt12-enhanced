// Optional browser test. No web server or connected device.
const {chromium} = require("playwright");
const {resolve} = require("node:path");
const {pathToFileURL} = require("node:url");
const fs = require("node:fs");
const assert = require("node:assert/strict");

(async () => {
  const browser = await chromium.launch({channel: process.env.BROWSER_CHANNEL});
  try {
    const page = await browser.newPage({offline: true, serviceWorkers: "block"});
    const errors = [];
    page.setDefaultTimeout(5000);
    page.on("pageerror", e => errors.push(e.name));
    page.on("request", r => {
      if (/^https?:/.test(r.url())) errors.push("external request");
    });
    await page.goto(pathToFileURL(resolve("web/index.html")).href);
    assert.match(await page.innerText("#status"), /No router connected/);
    const tab = name => page.click('[data-tab="' + name + '"]');
    for (const width of [390, 1280]) {
      await page.setViewportSize({width, height: 830});
      for (const name of ["network", "connections", "rules", "test", "settings", "sites"]) {
        await tab(name);
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
          name + " overflows at " + width);
      }
    }
    if (process.argv.includes("--capture")) {
      fs.mkdirSync("out", {recursive: true});
      await page.screenshot({path: "out/panel.png"});
    }
    await page.getByRole("button", {name: "Add Video demo", exact: true}).click();
    assert.match(await page.inputValue("#domains"), /video\.example/);
    await page.keyboard.press("Escape");
    await tab("settings");
    const file = "examples/streaming.json";
    const upload = async (input, accept = true) => {
      const [picker] = await Promise.all([page.waitForEvent("filechooser"), page.click("#import")]);
      const dialog = page.waitForEvent("dialog");
      await picker.setFiles(input);
      const prompt = await dialog;
      assert.match(prompt.message(), /^Replace the draft/);
      if (accept) await prompt.accept();
      else await prompt.dismiss();
    };
    const downloadPolicy = async () => {
      const [download] = await Promise.all([page.waitForEvent("download"), page.click("#export")]);
      return JSON.parse(fs.readFileSync(await download.path()));
    };
    const initial = await downloadPolicy();
    await upload(file, false);
    assert.deepEqual(await downloadPolicy(), initial);
    await upload(file);
    await page.waitForFunction(() => !document.querySelector("#undo").hidden);
    assert.match(await page.innerText("#status"), /Export JSON/);
    const imported = await downloadPolicy();
    assert.deepEqual(imported, JSON.parse(fs.readFileSync(file)));
    await tab("test");
    for (const [q, expected] of [["shop.video.example", /Direct internet \(WAN\) · store · priority 10/],
                                 ["video.example", /Lab tunnel · stream · priority 20/]]) {
      await page.fill("#client", "10.77.0.2");
      await page.fill("#query", q);
      await page.click("#diagnostic button");
      assert.match(await page.innerText("#answer"), expected);
    }
    await tab("settings");
    for (const [text, expected] of [
      ['{"version":1,"version":1,"rules":[],"groups":[]}', /Duplicate JSON field/],
      ['{', /valid UTF-8 JSON/],
      [' '.repeat(32769), /exceeds/],
    ]) {
      await page.setInputFiles("#file", {name:"synthetic.json", mimeType:"application/json",
        buffer:Buffer.from(text)});
      await page.waitForFunction(source => new RegExp(source).test(document.querySelector("#status").textContent), expected.source);
      assert.deepEqual(await downloadPolicy(), imported);
    }
    page.once("dialog", dialog => dialog.accept());
    await page.click("#undo");
    assert.ok(await page.isHidden("#undo"), "discard must restore the canonical seed");
    assert.match(await page.innerText("#draftState"), /^No changes/);
    assert.deepEqual(await downloadPolicy(), initial);
    await upload("examples/empty.json");
    await page.waitForFunction(() => !document.querySelector("#undo").hidden);
    assert.deepEqual(await downloadPolicy(), {version:1, groups:[], rules:[]});
    assert.deepEqual(errors, []);
    console.log("PASS offline panel", browser.version());
  } finally {
    await browser.close();
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
