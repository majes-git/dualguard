// A browser with a virtual authenticator for test/android.sh. It confirms each page whose
// address it gets in a line, and passes the answer for the app on to the phone.
"use strict";
const { execFileSync } = require("child_process");
const readline = require("readline");
const { chromium } = require("playwright-core");

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME, args: ["--no-sandbox", "--no-proxy-server"] });
  const page = await (await browser.newContext()).newPage();
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
  });
  await page.route(/^http:\/\/127\.0\.0\.1:/, async (route) => {
    const url = new URL(route.request().url());
    url.port = execFileSync("adb", ["forward", "tcp:0", `tcp:${url.port}`], { encoding: "utf8" }).trim();
    const answer = await fetch(url);
    await route.fulfill({ status: answer.status, contentType: "text/html", body: await answer.text() });
  });
  for await (const address of readline.createInterface({ input: process.stdin })) {
    await page.goto(address);
    await page.click("#start");
    await page.waitForFunction(() => /Done|is confirmed/.test(document.body.innerText));
    console.log("done", new URL(address).pathname.split("/")[1]);
  }
  await browser.close();
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
