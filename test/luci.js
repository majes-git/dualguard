// Tests the pages of LuCI in Chrome, after KEEP=1 test/openwrt.sh:
// node test/luci.js [DIRECTORY_FOR_SCREENSHOTS]. NODE_PATH has playwright-core or playwright,
// CHROME is the browser.
const assert = require("node:assert");
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");
let playwright;
try { playwright = require("playwright-core"); } catch { playwright = require("playwright"); }

const base = "http://172.31.2.2/cgi-bin/luci/";
const shots = process.argv[2];
const router = (command) => execFileSync("docker", ["exec", "dualguard-openwrt", "sh", "-c", command], { encoding: "utf8" });

(async () => {
  router("uci set luci.main.lang=de; uci commit luci; rm -f /tmp/luci-indexcache*");
  const browser = await playwright.chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
  const context = await browser.newContext({ viewport: { width: 1200, height: 900 }, locale: "de-DE", acceptDownloads: true });
  const page = await context.newPage();
  page.setDefaultTimeout(15000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) errors.push(m.text()); });
  const shot = async (name) => { if (shots) { fs.mkdirSync(shots, { recursive: true }); await page.screenshot({ path: `${shots}/${name}.png` }); } };
  const modal = page.locator("#modal_overlay .modal");
  const press = (name) => modal.getByRole("button", { name, exact: true }).click();
  const open = (path) => page.goto(base + "admin/vpn/dualguard/" + path);
  try {
    await page.goto(base);
    await page.locator("button.cbi-button-positive, input[type=submit], button[type=submit]").first().click();
    await page.waitForSelector("#mainmenu, header");
    await open("settings");
    await page.getByText("Öffentliche Adresse", { exact: true }).waitFor();
    errors.length = 0; // LuCI itself causes some on its login page

    console.log("== settings");
    await shot("einstellungen");
    for (const [tab, text] of [["Zweite Faktoren", "Hardware-Schlüssel nur im YubiKey"], ["Geräte ohne zweiten Faktor", "Erlaubte Ziele"], ["TLS", "VPN über TLS"], ["Erweitert", "Port für die Anmeldung"]]) {
      await page.locator(".cbi-tabmenu a", { hasText: tab }).click();
      await page.getByText(text, { exact: true }).waitFor();
    }
    await page.locator("[data-name=basic_address] .add-item input").first().evaluate((i) => { i.value = "10.55.1.0/24"; i.dispatchEvent(new Event("change", { bubbles: true })); i.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", keyCode: 13, bubbles: true })); });
    await page.locator("[data-name=mtu] input").first().fill("1380");
    await page.locator("[data-name=client_metric] input").first().fill("100");
    await page.locator(".cbi-page-actions .cbi-button-apply, .cbi-page-actions .cbi-button-positive").first().click();
    for (let i = 0; ; i++) {
      await page.waitForTimeout(500);
      const config = router("dualguard-server config || true");
      if (/MTU = 1380[^]*ClientMetric = 100/.test(config) && config.includes("BasicAddress = 10.55.1.0/24")) break;
      assert(i < 40, "the settings do not reach the server");
    }

    console.log("== users");
    await page.waitForTimeout(3000); // LuCI confirms the change
    await open("users");
    await page.getByRole("button", { name: "Benutzer anlegen…" }).click();
    await modal.locator("input").first().fill("max laptop");
    await press("Anlegen");
    await modal.getByText("Im Namen sind Buchstaben, Ziffern und _ . @ - erlaubt.").waitFor();
    await modal.locator("input").first().fill("max-laptop");
    await shot("anlegen");
    await press("Anlegen");
    await modal.locator("img").waitFor();
    assert(await modal.locator("img").evaluate((i) => i.complete && i.naturalWidth > 100), "no QR code");
    await shot("zugang");
    const [download] = await Promise.all([page.waitForEvent("download"), press("max-laptop.dgconf herunterladen")]);
    assert.equal(download.suggestedFilename(), "max-laptop.dgconf");
    assert.match(fs.readFileSync(await download.path(), "utf8"), /# .*\n[^]*\[Profile\]/);
    await press("Schließen");

    await page.getByRole("button", { name: "Benutzer anlegen…" }).click();
    await modal.locator("input").first().fill("max-laptop");
    await press("Anlegen");
    await modal.getByText("Den Benutzer max-laptop gibt es schon.").waitFor();
    await modal.locator("input").first().fill("max-phone");
    await modal.locator("select").selectOption("wireguard");
    await modal.getByText("kommt ins VPN, bis du").waitFor();
    await press("Anlegen");
    await modal.getByRole("button", { name: "max-phone.conf herunterladen" }).waitFor();
    await press("Schließen");

    await page.getByRole("button", { name: "Benutzer anlegen…" }).click();
    await modal.locator("input").first().fill("max-tablet");
    await modal.locator("select").selectOption("basic");
    await modal.locator("#dualguard-once").check();
    await shot("basic");
    await press("Anlegen");
    await modal.locator("img").waitFor();
    const [once] = await Promise.all([page.waitForEvent("download"), press("max-tablet.dgconf herunterladen")]);
    assert.match(fs.readFileSync(await once.path(), "utf8"), /^\[Import\][^]*Code = /);
    await press("Schließen");
    assert.match(router("dualguard-server user list"), /max-tablet.*10\.55\.1\.2\tBasic/);
    await page.locator("#dualguard-users tr", { hasText: "max-tablet" }).getByRole("button").click();
    await modal.getByText("keiner, Modus Basic").waitFor();
    await modal.getByText("noch nicht benutzt, gilt bis").waitFor();
    await press("Schließen");

    console.log("== details");
    const row = page.locator("#dualguard-users tr", { hasText: "max-laptop" });
    await page.locator("#dualguard-users tr", { hasText: "max-phone" }).waitFor();
    await shot("benutzer");
    await row.getByRole("button").click();
    await modal.getByText("Regeln für zweite Faktoren").click();
    await modal.locator("select[data-factor=windows_hello]").selectOption("forbid");
    await modal.locator("select[data-factor=hardware_key]").selectOption("allow");
    await shot("details");
    await press("Regeln speichern");
    await page.waitForTimeout(1500);
    assert.match(router("dualguard-server user 2fa max-laptop"), /windows_hello\s+forbidden \(rule[^]*hardware_key\s+allowed \(rule/);
    await press("Sperren…");
    await press("Sperren");
    await modal.getByRole("button", { name: "Entsperren", exact: true }).waitFor();
    assert.match(router("dualguard-server user list"), /max-laptop.*disabled/);
    await press("Entsperren");
    await modal.getByRole("button", { name: "Sperren…", exact: true }).waitFor();
    await press("Zurücksetzen…");
    await press("Zurücksetzen");
    await modal.getByRole("button", { name: "max-laptop.dgconf herunterladen" }).waitFor();
    await press("Schließen");
    for (const name of ["max-laptop", "max-phone", "max-tablet"]) {
      await page.locator("#dualguard-users tr", { hasText: name }).getByRole("button").click();
      await press("Entfernen…");
      await press("Entfernen");
      await page.locator("#dualguard-users tr", { hasText: name }).waitFor({ state: "detached" });
    }

    console.log("== log");
    await open("log");
    await page.waitForFunction(() => /dg0|ready/.test(document.getElementById("dualguard-log")?.value));
    await shot("protokoll");

    console.log("== English");
    router("uci set luci.main.lang=en; uci commit luci");
    await open("users");
    await page.getByRole("button", { name: "Add user…" }).waitFor();
    await shot("users-en");

    console.log("== a server that is off");
    router("uci set dualguard.server.enabled=0; uci commit dualguard; /etc/init.d/dualguard-server reload");
    await page.getByText("The server is off.").waitFor();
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
