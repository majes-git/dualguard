// Tests the page for updates in LuCI with Chrome, after KEEP=1 test/openwrt-updates.sh:
// node test/luci-updates.js [DIRECTORY_FOR_SCREENSHOTS]. NODE_PATH has playwright-core or
// playwright, CHROME is the browser.
const assert = require("node:assert");
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");
let playwright;
try { playwright = require("playwright-core"); } catch { playwright = require("playwright"); }

const base = "http://172.31.3.2/cgi-bin/luci/";
const shots = process.argv[2];
const router = (command) => execFileSync("docker", ["exec", "dualguard-openwrt-updates", "sh", "-c", command], { encoding: "utf8" });

(async () => {
  router("uci set luci.main.lang=de; uci commit luci; rm -f /tmp/luci-indexcache*");
  const browser = await playwright.chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
  const page = await (await browser.newContext({ viewport: { width: 1200, height: 1000 }, locale: "de-DE" })).newPage();
  page.setDefaultTimeout(20000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const shot = async (name) => { if (shots) { fs.mkdirSync(shots, { recursive: true }); await page.screenshot({ path: `${shots}/${name}.png` }); } };
  try {
    await page.goto(base);
    await page.locator("button.cbi-button-positive, input[type=submit], button[type=submit]").first().click();
    await page.waitForSelector("#mainmenu, header");
    await page.goto(base + "admin/vpn/dualguard-updates");
    await page.getByText("Updates automatisch installieren", { exact: true }).waitFor();
    errors.length = 0; // LuCI itself causes some on its login page

    console.log("== settings");
    const time = page.locator("[data-name=time]");
    assert(!(await time.isVisible()), "the time is visible although updates are off");
    await page.locator("[data-name=auto] input[type=checkbox]").check();
    await time.locator("input").first().fill("25:00");
    await time.locator("input").first().blur();
    await page.locator("[data-name=time] .cbi-input-invalid").waitFor();
    await time.locator("input").first().fill("02:30");
    await page.locator(".cbi-page-actions .cbi-button-apply, .cbi-page-actions .cbi-button-positive").first().click();
    for (let i = 0; !/^30 2 \* \* \* .*dualguard-updates update$/m.test(router("cat /etc/crontabs/root 2>/dev/null || true")); i++) {
      assert(i < 40, "the time does not reach the crontab");
      await page.waitForTimeout(500);
    }

    console.log("== update");
    await page.waitForTimeout(3000); // LuCI confirms the change
    const hint = page.locator("#dualguard-updates-hint");
    const now = page.getByRole("button", { name: "Jetzt aktualisieren" });
    await page.getByRole("button", { name: "Jetzt suchen" }).click();
    await hint.getByText("Es gibt eine neue Version.").waitFor();
    const row = page.locator("#dualguard-updates-packages tr", { hasText: "dualguard-server" });
    const versions = (await row.innerText()).match(/[\d.]+-r1/g);
    assert.equal(new Set(versions).size, 2);
    await shot("updates");
    await now.click();
    await hint.getByText("Alles ist auf dem neuesten Stand.").waitFor({ timeout: 60000 });
    assert(await now.isDisabled());
    assert(router("apk list --installed dualguard-server").includes(versions[1]), "the new version is not installed");
    await shot("aktuell");

    console.log("== without the repository");
    router("sed -i /dualguard/d /etc/apk/repositories.d/customfeeds.list");
    await hint.getByText("ist auf diesem Router nicht eingerichtet").waitFor();
    assert.deepEqual(errors, []);
    console.log("OK");
  } catch (e) {
    await page.screenshot({ path: `${shots || "/tmp"}/failed.png` });
    console.error(errors);
    throw e;
  } finally {
    await browser.close();
  }
})().catch((e) => { console.error(e); process.exit(1); });
