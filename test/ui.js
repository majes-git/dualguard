// Test of the management UI in Chromium, with the real server.
// Usage: node test/ui.js BINDIR, as root. BINDIR has dualguard-server.
// Needs the npm package playwright or playwright-core, and optionally CHROME.
// SHOTS is a directory for screenshots.
"use strict";
const { execFileSync, spawn } = require("child_process");
const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
let playwright;
try { playwright = require("playwright"); } catch { playwright = require("playwright-core"); }

const bin = path.resolve(process.argv[2], "dualguard-server");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dualguard-"));
const config = path.join(tmp, "server.conf");
const env = {
  ...process.env, DUALGUARD_CONFIG: config, DUALGUARD_SOCKET: path.join(tmp, "socket"),
  DUALGUARD_STATE: path.join(tmp, "state"), DUALGUARD_RUNTIME: path.join(tmp, "run"),
};
const run = (args, input = "") => execFileSync(bin, args, { cwd: tmp, encoding: "utf8", env, input, stdio: ["pipe", "pipe", "pipe"] });
const password = "correct horse battery";
const url = "http://localhost:18445/";

// totp computes the current code.
function totp(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret].map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const sum = crypto.createHmac("sha1", key).update(step).digest();
  return String((sum.readUInt32BE(sum[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
}

async function main() {
  run(["init", "--endpoint", "vpn.example.com"]);
  run(["user", "add", "anna-laptop", "--address", "auto"]);
  fs.writeFileSync(config, fs.readFileSync(config, "utf8")
    .replace(/^#WebURL.*/m, "WebURL = http://localhost:18080\nWebListen = 127.0.0.1:18080\nWebTLS = off\nUIListen = 127.0.0.1:18445"));
  const anna = fs.readFileSync(config, "utf8").match(/^Name = anna-laptop\n(?:.*\n)*?PublicKey = (\S+)/m)[1];
  const macs = [["MacBook Air", "touch_id"], ["PC", "windows_hello"], ["Laptop", "security_key"]].map(([name, kind]) => ({ kind, public_key: Buffer.from(name).toString("base64"), name, added: "2026-12-28T12:00:00Z" }));
  fs.mkdirSync(path.join(tmp, "state"));
  fs.writeFileSync(path.join(tmp, "state", "biometrics.json"), JSON.stringify({ [anna]: macs }));
  assert.throws(() => run(["ui", "totp"]), /no access yet/);
  assert.throws(() => run(["ui", "setup"], "short\n"), /at least 12/);
  const secret = run(["ui", "setup"], password + "\n").match(/Secret: (\S+)/)[1];
  assert.ok(run(["ui", "totp"]).includes(secret));

  const server = spawn(bin, ["run"], { cwd: tmp, env });
  let log = "";
  await new Promise((resolve, reject) => {
    server.stderr.on("data", (data) => { log += data; if (log.includes("ready:")) resolve(); });
    server.on("exit", () => reject(new Error(log)));
  });
  const browser = await playwright.chromium.launch({ executablePath: process.env.CHROME, args: ["--no-sandbox", "--no-proxy-server"] });
  try {
    const context = await browser.newContext({ locale: "de-DE", acceptDownloads: true, viewport: { width: 1100, height: 760 } });
    const page = await context.newPage();
    const problems = [];
    page.on("pageerror", (error) => problems.push(error.message));
    page.on("console", (m) => { if (m.type() === "error" && !m.text().includes("status of 4")) problems.push(m.text()); });
    const shot = async (name) => { if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, name + ".png") }); };
    const see = (text, where = "body") => page.locator(where).getByText(text).first().waitFor();
    const downloaded = async (button) => {
      const [file] = await Promise.all([page.waitForEvent("download"), page.click(button)]);
      return { name: file.suggestedFilename(), text: fs.readFileSync(await file.path(), "utf8") };
    };

    console.log("login");
    await page.goto(url);
    await page.fill("#password", "wrong password");
    await page.fill("#code", totp(secret));
    await see("ist falsch", "#login");
    await page.fill("#password", password);
    await page.fill("#code", "123 45");
    await shot("ui-login");
    await page.fill("#code", totp(secret)); // logs in without a click
    await see("anna-laptop", "#list");

    console.log("new user");
    await page.click("#add");
    await page.fill("#new-name", "max-laptop");
    await page.click("#create button.primary");
    await see("max-laptop", "#user-name");
    await page.waitForSelector("#qr:not([hidden])");
    assert.ok(await page.$eval("#qr-image", async (i) => { await i.decode(); return i.naturalWidth > 200; }));
    await shot("ui-user");
    const profile = await downloaded("#download");
    assert.equal(profile.name, "max-laptop.dgconf");
    assert.match(profile.text, /geheim halten/);
    const privateKey = profile.text.match(/^PrivateKey = (\S+)/m)[1];
    assert.ok(fs.readFileSync(config, "utf8").includes(privateKey));
    await page.click("#passkey-link");
    await page.waitForFunction(() => /\/register\//.test(document.getElementById("link-url").value));
    const link = await page.inputValue("#link-url");
    const answer = async () => (await context.request.post(link + "/options")).status();
    assert.equal(await answer(), 200);

    console.log("forbidden second factors");
    assert.throws(() => run(["user", "2fa", "max-laptop", "--forbid", "totp"]), /cannot be forbidden/);
    assert.match(run(["user", "2fa", "max-laptop", "--forbid", "passkey,touch_id"]), /^passkey +forbidden \(rule of this user\)\ntouch_id +forbidden .*\nwindows_hello +allowed\n/);
    assert.equal(await answer(), 400); // the open link has ended, too
    await see("Passkey, Touch ID", "#facts");
    assert.equal(await page.isVisible("#passkey-link"), false);
    await shot("ui-forbidden");
    assert.throws(() => run(["user", "passkey", "max-laptop"]), /forbidden/);
    fs.writeFileSync(config, fs.readFileSync(config, "utf8").replace(/^#Forbid2FA.*/m, "Forbid2FA = passkey"));
    assert.match(run(["user", "2fa", "max-laptop", "--forbid", "none", "--allow", "passkey"]), /^passkey +allowed \(rule of this user\)\ntouch_id +allowed\n/);
    assert.match(run(["user", "passkey", "max-laptop"]), /\/register\//);
    assert.throws(() => run(["user", "passkey", "anna-laptop"]), /forbidden/);
    fs.writeFileSync(config, fs.readFileSync(config, "utf8").replace(/^Forbid2FA = passkey\n/m, ""));
    run(["reload"]);
    await page.waitForSelector("#passkey-link:not([hidden])");
    await page.click("#user .close");

    console.log("a user from before the UI needs a new profile");
    await page.click("[data-user=anna-laptop]");
    assert.equal(await page.isVisible("#download"), false);
    assert.equal(await page.locator("#biometric-list li").count(), 3);
    assert.match(await page.textContent("#biometric-list"), /MacBook Air, Touch ID seit .*PC, Windows Hello seit .*, ohne Nachweis vom TPM.*Laptop, Sicherheitsschlüssel seit /);
    await shot("ui-biometrics");
    await page.click("#biometric-list li:has-text('MacBook Air') button");
    await page.click("#confirm-yes");
    await page.waitForFunction(() => document.querySelectorAll("#biometric-list li").length === 2);
    assert.match(run(["user", "biometrics", "anna-laptop"]), /^ID.*\n\S+ +windows_hello \(no TPM\) +PC .*\n\S+ +security_key +Laptop .*\n$/);
    await page.click("#new-profile");
    const fresh = await Promise.all([page.waitForEvent("download"), page.click("#confirm-yes")]);
    assert.equal(fresh[0].suggestedFilename(), "anna-laptop.dgconf");
    await page.waitForSelector("#download:not([hidden]):enabled");
    assert.equal(await page.isVisible("#biometrics"), false); // they belong to the old profile
    await page.click("#show-qr");
    await page.waitForSelector("#qr:not([hidden])");
    const key = await page.innerText("#qr-key");
    await page.click("#new-totp-secret");
    await page.click("#confirm-yes");
    await page.waitForFunction((old) => document.getElementById("qr-key").innerText !== old, key);
    await page.click("#user .close");

    console.log("a device with the common WireGuard app");
    await page.click("#add");
    await page.fill("#new-name", "max@phone-with-long-name");
    await page.selectOption("#new-mode", "wireguard");
    await see("bis du den Benutzer sperrst oder entfernst", "#create");
    assert.equal(await page.isVisible("#totp-row"), false);
    await shot("ui-device-new");
    await page.click("#create button.primary");
    await page.waitForSelector("#profile-qr:not([hidden])");
    assert.ok(await page.$eval("#profile-qr-image", async (i) => { await i.decode(); return i.naturalWidth > 300; }));
    for (const id of ["#totp", "#passkeys", "#biometrics", "#kick"]) assert.equal(await page.isVisible(id), false);
    await shot("ui-device");
    const device = await downloaded("#download");
    assert.equal(device.name, "max-phone-with-.conf");
    assert.match(device.text, /^\[Interface\]\nPrivateKey = /);
    if (process.env.SHOTS) fs.writeFileSync(path.join(process.env.SHOTS, "device.conf"), device.text);
    await page.click("#new-profile");
    await page.click("#confirm-yes");
    await page.waitForFunction((old) => { const i = document.getElementById("profile-qr-image"); return i.src && i.src !== old; }, await page.getAttribute("#profile-qr-image", "src"));
    await page.click("#user .close");

    console.log("a device in the mode Basic with a one-time code");
    await page.click("#add");
    await page.fill("#new-name", "tablet");
    await page.selectOption("#new-mode", "basic");
    await page.check("#new-code");
    await see("bis du den Benutzer sperrst oder entfernst", "#create");
    assert.equal(await page.isVisible("#totp-row"), false);
    await shot("ui-basic-new");
    await page.click("#create button.primary");
    await page.waitForSelector("#import-text:not([hidden])");
    const code = await page.inputValue("#import-text");
    assert.match(code, /^\[Import\]\nName = tablet\nCode = \S{43}\n/);
    assert.ok(await page.$eval("#profile-qr-image", async (i) => { await i.decode(); return i.naturalWidth > 300; }));
    await see("ist nur jetzt zu sehen", "#profile-text");
    for (const id of ["#totp", "#passkeys", "#download", "#kick"]) assert.equal(await page.isVisible(id), false);
    await shot("ui-basic");
    assert.match(run(["user", "list"]), /tablet\t[^\t]+\tBasic\tnot imported yet/);
    await page.click("#new-import");
    await page.waitForFunction((old) => { const t = document.getElementById("import-text").value; return t && t !== old; }, code);
    await page.click("#user .close");
    await see("Noch nicht importiert", "#list");

    console.log("the other language");
    await page.click("header .language");
    await see("Add user", "#add");
    await page.reload(); // the choice stays
    await see("Not connected", "#list");
    await page.click("[data-user=max-laptop]");
    assert.match((await downloaded("#download")).text, /Keep this file secret/);
    await page.click("#user .close");
    await page.click("header .language");
    await see("Benutzer anlegen", "#add");

    console.log("mistakes");
    await page.click("#add");
    await page.fill("#new-name", "max-laptop");
    await page.click("#create button.primary");
    await see("gibt es schon", "#create");
    await page.fill("#new-name", "other");
    await page.fill("#new-address", "192.0.2.1");
    await page.click("#create button.primary");
    await see("liegt außerhalb der Netze", "#create");
    await page.click("#create .close");

    console.log("the command line and the UI see the same users");
    run(["user", "add", "from-cli", "--address", "auto"]);
    await see("from-cli", "#list"); // appears by itself
    await shot("ui-users");
    await page.fill("#search", "anna");
    assert.equal(await page.locator("#list tr").count(), 1);
    await page.fill("#search", "");
    await page.click("[data-user=from-cli]");
    await page.click("#disable");
    await page.click("#confirm-yes");
    await see("Gesperrt", "#facts");
    assert.match(run(["user", "list"]), /from-cli\t[^\t]+\tdisabled/);
    await shot("ui-disabled");
    await page.click("#enable");
    await see("Nicht verbunden", "#facts");
    assert.ok(!run(["user", "list"]).includes("disabled"));
    await page.click("#remove");
    await page.click("#confirm-yes");
    await page.waitForSelector("[data-user=from-cli]", { state: "detached" });
    assert.ok(!run(["user", "list"]).includes("from-cli"));

    if (process.env.SHOTS) {
      await page.emulateMedia({ colorScheme: "dark" });
      await page.setViewportSize({ width: 390, height: 760 });
      await shot("ui-narrow");
      await page.click("[data-user=max-laptop]");
      await shot("ui-narrow-user");
      await page.click("#user .close");
    }

    console.log("without access everything is gone");
    run(["ui", "remove"]);
    assert.ok(!fs.readFileSync(config, "utf8").includes(privateKey));
    await page.waitForSelector("#login:not([hidden])", { timeout: 10000 });
    await page.reload();
    await see("dualguard-server ui setup", "#setup");
    assert.deepEqual(problems, []);
    console.log("passed");
  } catch (error) {
    console.log(log);
    throw error;
  } finally {
    await browser.close();
    const exited = new Promise((resolve) => server.on("exit", resolve));
    server.kill();
    await exited; // it writes its sessions at the end
    fs.rmSync(tmp, { recursive: true });
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
