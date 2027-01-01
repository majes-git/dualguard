// Test of the login with a passkey in Chromium with a virtual authenticator.
// Usage: node test/passkey.js BINDIR, as root and with a running client
// service. BINDIR has dualguard, dualguard-server and the test server.
// Needs the npm package playwright or playwright-core, and optionally CHROME.
"use strict";
const { execFileSync, spawn } = require("child_process");
const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
let playwright;
try { playwright = require("playwright"); } catch { playwright = require("playwright-core"); }

const bin = path.resolve(process.argv[2]);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dualguard-"));
const config = path.join(tmp, "server.conf");
const env = { ...process.env, DUALGUARD_CONFIG: config, DISPLAY: "", WAYLAND_DISPLAY: "" };
const run = (name, ...args) =>
  execFileSync(path.join(bin, name), args, { cwd: tmp, encoding: "utf8", env: name === "dualguard" ? env : { ...env, DUALGUARD_SOCKET: "none" } });

// start runs a program until it prints something that matches.
function start(name, args, pattern) {
  const child = spawn(path.join(bin, name), args, { cwd: tmp, env });
  child.output = "";
  child.exited = new Promise((resolve) => child.on("exit", resolve));
  child.match = new Promise((resolve, reject) => {
    const read = (data) => {
      child.output += data;
      const found = child.output.match(pattern);
      if (found) resolve(found[0]);
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.on("exit", () => reject(new Error(`${name}: ${child.output}`)));
  });
  return child;
}

async function main() {
  run("dualguard-server", "init", "--endpoint", "127.0.0.1", "--routes", "10.99.0.0/24");
  run("dualguard-server", "user", "add", "passkey", "--address", "auto");
  const text = fs.readFileSync(config, "utf8").replace(/^#WebURL.*/m, "WebURL = http://localhost:18080\nWebListen = 127.0.0.1:18080");
  fs.writeFileSync(config, text);
  const server = start("server", ["-config", config], /http\S+\/register\/\S+/);
  const link = await server.match;
  run("dualguard", "import", "passkey.dgconf");
  const browser = await playwright.chromium.launch({ executablePath: process.env.CHROME, args: ["--no-sandbox", "--no-proxy-server"] });
  try {
    const page = await (await browser.newContext({ locale: "de-DE" })).newPage();
    page.on("pageerror", (error) => console.log("page:", error.message));
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const options = { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true };
    let { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options });
    const press = async (url, result) => {
      await page.goto(url);
      if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, `${url.includes("register") ? "register" : "login"}.png`) });
      await page.click("#start");
      await page.waitForFunction((want) => document.body.innerText.includes(want), result);
    };
    const passkeyLogin = () => start("dualguard", ["up", "passkey", "--passkey"], /http\S+\/login\/\S+/);

    console.log("without a passkey");
    assert.throws(() => run("dualguard", "up", "passkey", "--passkey"), /has no passkey/);

    console.log("registration, only once per link");
    await press(link, "Fertig");
    await press(link, "gilt nicht mehr");

    console.log("login");
    let client = passkeyLogin();
    const login = await client.match;
    await press(login, "ist bestätigt");
    assert.equal(await client.exited, 0, client.output);
    assert.match(client.output, /connected/);
    assert.match(execFileSync("curl", ["--noproxy", "*", "-sS", "--max-time", "3", "http://10.99.0.1/"], { encoding: "utf8" }), /hello/);
    await press(login, "gilt nicht mehr");

    console.log("a connected user adds a passkey with a new code");
    await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
    ({ authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options }));
    assert.throws(() => run("dualguard", "passkey", "--code", "000000"), /code is wrong/);
    const code = run("server", "-config", config, "-code").trim();
    const page2 = run("dualguard", "passkey", "--code", code).match(/http\S+\/register\/\S+/)[0];
    assert.throws(() => run("dualguard", "passkey", "--code", code), /already used/);
    await press(page2, "Fertig");
    run("dualguard", "down");
    assert.throws(() => run("dualguard", "passkey", "--code", code), /connect with a code first/);
    client = passkeyLogin();
    await press(await client.match, "ist bestätigt");
    assert.equal(await client.exited, 0, client.output);
    run("dualguard", "down");

    console.log("another person cannot confirm");
    client = passkeyLogin();
    await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
    await press(await client.match, "abgebrochen");
    await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });

    console.log("cancel");
    client.kill("SIGINT");
    assert.equal(await client.exited, 1, client.output);
    assert.match(run("dualguard", "status"), /disconnected/);
    await page.goto("http://localhost:18080/");
    assert.match(await page.innerText("body"), /404/);
    console.log("passed");
  } catch (error) {
    console.log(server.output);
    throw error;
  } finally {
    await browser.close();
    server.kill();
    run("dualguard", "remove", "passkey");
    fs.rmSync(tmp, { recursive: true });
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
