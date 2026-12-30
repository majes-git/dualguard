// Tests the pages of LuCI for the client in Chrome, after KEEP=1 test/openwrt-client.sh:
// ip netns exec owc-lan node test/luci-client.js [DIRECTORY_FOR_SCREENSHOTS].
// NODE_PATH has playwright-core or playwright, CHROME is the browser.
const assert = require("node:assert");
const crypto = require("node:crypto");
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");
let playwright;
try { playwright = require("playwright-core"); } catch { playwright = require("playwright"); }

const tmp = process.env.TMP_DIR || "/tmp/dualguard-openwrt-client";
const base = "http://172.31.4.2/cgi-bin/luci/";
const shots = process.argv[2];
const router = (command) => execFileSync("ssh", ["-q", "-i", `${tmp}/key`, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "root@172.31.4.2", command], { encoding: "utf8" });

async function code() { // a new one, because each works once
  const step = Math.max(Number(fs.readFileSync(`${tmp}/used`, "utf8")) + 1, Math.floor(Date.now() / 30000));
  while (step > Date.now() / 30000 + 1) await new Promise((done) => setTimeout(done, 500));
  fs.writeFileSync(`${tmp}/used`, String(step));
  const bits = [...fs.readFileSync(`${tmp}/totp`, "utf8").trim()].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = crypto.createHmac("sha1", Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))).update(counter).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
}

(async () => {
  router("printf 'test1234\\ntest1234\\n' | passwd; uci set luci.main.lang=de; uci commit luci; rm -f /tmp/luci-indexcache*");
  const browser = await playwright.chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
  const context = await browser.newContext({ viewport: { width: 1200, height: 1000 }, deviceScaleFactor: 2, locale: "de-DE" });
  const page = await context.newPage();
  page.setDefaultTimeout(20000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) errors.push(m.text()); });
  const shot = async (name) => { if (shots) { fs.mkdirSync(shots, { recursive: true }); await page.waitForTimeout(500); await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true }); } };
  const modal = page.locator("#modal_overlay .modal");
  const press = (name) => modal.getByRole("button", { name, exact: true }).click();
  const open = (path) => page.goto(base + "admin/vpn/dualguard-client/" + path);
  const profiles = page.locator("#dualguard-profiles"), hardware = page.locator("#dualguard-hardware");
  const state = (text) => page.locator("#dualguard-state", { hasText: text }).waitFor();
  try {
    await page.goto(base);
    await page.locator("input[type=password]").first().fill("test1234");
    await page.locator("button.cbi-button-positive, input[type=submit], button[type=submit]").first().click();
    await page.waitForSelector("#mainmenu, header");
    await open("connection");
    await page.getByRole("heading", { name: "Hardware-Schlüssel" }).waitFor();
    errors.length = 0; // LuCI itself causes some on its login page

    console.log("== profile");
    await page.getByRole("button", { name: "Ausschalten" }).click();
    await page.getByText("Bleibt verbunden").waitFor({ state: "detached" });
    await profiles.getByRole("button", { name: "Löschen" }).click();
    await press("Löschen");
    await page.getByText("Es gibt noch keine Profile.").waitFor();
    await page.getByRole("button", { name: "Profil hinzufügen …" }).click();
    await press("Hinzufügen");
    await modal.getByText("Wähle eine Datei.").waitFor();
    await modal.locator("input[type=file]").setInputFiles({ name: "x.dgconf", mimeType: "text/plain", buffer: Buffer.from("<b>'$(touch /tmp/hacked)'</b>") });
    await press("Hinzufügen");
    await page.waitForFunction(() => !/Wähle eine Datei/.test(document.querySelector(".dualguard-error").textContent));
    await shot("client-fehler");
    await modal.locator("input[type=file]").setInputFiles(`${tmp}/router.dgconf`);
    await press("Hinzufügen");
    await profiles.getByText("router", { exact: true }).waitFor();
    assert.equal(router("ls /tmp/hacked 2>/dev/null || true"), "");
    await hardware.getByRole("button", { name: "Für das Profil einrichten …" }).click(); // says what is missing
    await page.locator(".alert-message.danger", { hasText: "Verbinde" }).waitFor();

    console.log("== login with a code");
    await profiles.getByRole("button", { name: "Verbinden …" }).click();
    await modal.locator("input").fill("12");
    await press("Verbinden");
    await modal.getByText("Gib den Code aus der Authenticator-App ein.").waitFor();
    await modal.locator("input").fill("000000");
    await press("Verbinden");
    await modal.getByText(/Code ist falsch/).waitFor();
    await modal.locator("input").fill(await code());
    await shot("client-anmelden");
    await modal.locator("input").press("Enter");
    await state("verbunden");
    await page.getByText("10.77.0.2/32").waitFor();

    console.log("== hardware key");
    await hardware.getByRole("button", { name: "Schlüssel ersetzen …" }).click();
    await press("Schlüssel erzeugen");
    await modal.getByText("Bestätige, dass sich das nicht rückgängig machen lässt.").waitFor();
    if (await modal.locator("input[name=management]").count()) { // a YubiKey
      await modal.locator("input[name=management]").fill("xyz");
      await modal.locator("input[name=confirmed]").check();
      await press("Schlüssel erzeugen");
      await modal.getByText("Der Management-Key muss aus hexadezimalen Ziffern bestehen.").waitFor();
      await modal.locator("input[name=management]").fill("00".repeat(24));
      await press("Schlüssel erzeugen");
      await page.getByText(/Der letzte Schlüssel wurde nicht erzeugt/).waitFor();
      await shot("client-schluessel-fehler");
      await hardware.getByRole("button", { name: "Schlüssel ersetzen …" }).click();
    } else {
      await modal.getByText(/entsteht im TPM/).waitFor();
    }
    await modal.locator("input[name=confirmed]").check();
    await shot("client-schluessel");
    await press("Schlüssel erzeugen");
    await page.getByText(/Der letzte Schlüssel wurde nicht erzeugt/).waitFor({ state: "detached" });
    await hardware.getByRole("button", { name: "Für das Profil einrichten …" }).click();
    await modal.locator("input").fill(await code());
    await shot("client-einrichten");
    await press("Einrichten");
    await page.getByText("Bleibt verbunden").waitFor();
    await hardware.locator("tr", { hasText: "hat einen Schlüssel" }).getByText("router", { exact: true }).waitFor();
    await profiles.locator("tr", { hasText: "router" }).getByText(/^(QEMU|YubiKey|TPM)/).waitFor();
    await shot("client-verbindung");

    console.log("== disconnect and connect with the key");
    await page.getByRole("button", { name: "Trennen", exact: true }).click();
    await state("nicht verbunden");
    await page.getByText(/angehalten, bis du wieder verbindest/).waitFor();
    await profiles.getByRole("button", { name: "Mit Hardware-Schlüssel verbinden" }).click();
    await state(/^● verbunden/);
    await page.getByText(/angehalten, bis du wieder verbindest/).waitFor({ state: "detached" });

    console.log("== settings");
    await open("settings");
    await page.getByText("Domains im VPN", { exact: true }).waitFor();
    await shot("client-einstellungen");
    await page.locator("[data-name=enabled] input[type=checkbox]").uncheck();
    await page.locator(".cbi-page-actions .cbi-button-apply, .cbi-page-actions .cbi-button-positive").first().click();
    for (let i = 0; /running/.test(router("/etc/init.d/dualguard status || true")); i++) {
      await page.waitForTimeout(500);
      assert(i < 40, "the client still runs");
    }
    await page.waitForTimeout(3000); // LuCI confirms the change
    await open("connection");
    await page.getByText("Der Client ist in den Einstellungen ausgeschaltet.").waitFor();
    router("uci set dualguard-client.client.enabled=1; uci commit dualguard-client; /etc/init.d/dualguard restart");
    await state(/^● verbunden/); // by itself

    console.log("== log");
    await open("log");
    await page.waitForFunction(() => /Hardware-Schlüssel/.test(document.getElementById("dualguard-client-log")?.value));
    await shot("client-protokoll");

    console.log("== English");
    router("uci set luci.main.lang=en; uci commit luci");
    await open("connection");
    await page.getByRole("button", { name: "Add profile…" }).waitFor();
    await shot("client-en");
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
