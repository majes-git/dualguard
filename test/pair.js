// The part of test/pair.sh with a passkey: node pair.js REGISTRATION_LINK CLIENT
"use strict";
const { spawn } = require("child_process");
let playwright;
try { playwright = require("playwright"); } catch { playwright = require("playwright-core"); }
const [link, client] = process.argv.slice(2);

async function main() {
  const browser = await playwright.chromium.launch({ executablePath: process.env.CHROME, args: ["--no-sandbox", "--no-proxy-server"] });
  try {
    const page = await (await browser.newContext({ locale: "en-US" })).newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
    });
    const press = async (url, answer) => {
      await page.goto(url);
      const response = page.waitForResponse((r) => r.url().endsWith("/finish"));
      await page.click("#start");
      if (!(await response).ok()) throw new Error(`${answer}: ${await (await response).text()}`);
    };
    await press(link, "registration");
    const login = spawn(client, ["up", "pair", "--passkey"], { env: { ...process.env, DISPLAY: "", WAYLAND_DISPLAY: "" } });
    let output = "";
    const exited = new Promise((resolve) => login.on("exit", resolve));
    const url = new Promise((resolve, reject) => {
      const read = (data) => {
        output += data;
        const found = output.match(/http\S+\/login\/\S+/);
        if (found) resolve(found[0]);
      };
      login.stdout.on("data", read);
      login.stderr.on("data", read);
      login.on("exit", () => reject(new Error(output)));
    });
    await press(await url, "login");
    if ((await exited) !== 0) throw new Error(output);
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
