// Tests the page of LuCI that writes the firmware to an ESP32-C3. A chip in the
// emulator takes the place of the board, behind an imitation of Web Serial:
// node test/luci-esp32.js PACKAGES FIRMWARE_FOR_QEMU [DIRECTORY_FOR_SCREENSHOTS]
// PACKAGES is the output of packaging/openwrt/build.sh, and the firmware comes from
// QEMU=1 firmware/esp32c3/build.sh. Needs docker and OpenWrt 25.12, which it starts itself.
// NODE_PATH has playwright-core or playwright, CHROME is the browser.
const assert = require("node:assert");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const { execFileSync } = require("node:child_process");
let playwright;
try { playwright = require("playwright-core"); } catch { playwright = require("playwright"); }

const [packages, firmware, shots] = process.argv.slice(2);
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const chipName = "dualguard-esp32-page", routerName = "dualguard-esp32-luci", chipPort = 5656;

// The chip with its reset lines, as its USB part treats them.
class Chip {
  constructor(directory) {
    this.directory = directory;
    fs.chmodSync(directory, 0o755);
    this.lines = { dtr: false, rts: false };
    this.starts = [];
  }
  blank() {
    fs.writeFileSync(this.directory + "/flash", Buffer.alloc(4 << 20, 0x5a)); // another program
    const efuse = Buffer.alloc(1024);
    Buffer.from([4, 3, 2, 1, 0, 0xac, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c]).copy(efuse, 24); // MAC address and version 0.3
    fs.writeFileSync(this.directory + "/efuse", efuse);
    for (const f of ["flash", "efuse"]) fs.chmodSync(`${this.directory}/${f}`, 0o666);
  }
  async start(download) {
    this.stop();
    this.starts.push(download ? "download" : "program");
    docker("run", "-d", "--rm", "--name", chipName, "-p", `127.0.0.1:${chipPort}:5555`, "-v", this.directory + ":/stick", "--entrypoint", "bash", process.env.IDF_IMAGE || "espressif/idf:v5.5.7", "-c",
      `exec /opt/esp/tools/qemu-riscv32/*/qemu/bin/qemu-system-riscv32 -M esp32c3 -nographic -monitor none
        -drive file=/stick/flash,if=mtd,format=raw
        -drive file=/stick/efuse,if=none,format=raw,id=efuse -global driver=nvram.esp32c3.efuse,property=drive,value=efuse
        -global driver=timer.esp32c3.timg,property=wdt_disable,value=true ${download ? "-global driver=esp32c3.gpio,property=strap_mode,value=0x02" : ""}
        -serial tcp::5555,server`.replace(/\s*\n\s*/g, " "));
    // the emulator waits for the connection
    for (let i = 0; ; i++) {
      this.socket = net.connect(chipPort, "127.0.0.1");
      const greeting = await new Promise((done) => {
        this.socket.once("data", done);
        this.socket.once("error", () => done());
        this.socket.once("close", () => done());
      });
      if (greeting) break; // the ROM always prints something
      assert(i < 60, "the emulator does not start");
      await sleep(100);
    }
    this.socket.on("error", () => {});
    this.socket.on("data", (data) => this.receive?.([...data]));
  }
  stop() {
    this.socket?.destroy();
    try { docker("rm", "-f", chipName); } catch { /* was not running */ }
  }
  async signals(change) {
    const { dtr, rts } = Object.assign(this.lines, change);
    if (dtr && !rts) this.download = true;
    if (!dtr && !rts) this.download = false;
    if (!dtr && rts) await this.start(this.download);
  }
}

// runs in the page
function imitateSerial() {
  class Port extends EventTarget {
    getInfo() { return { usbVendorId: 0x303a, usbProductId: 0x1001 }; }
    async open() {
      if (window.busy || this.readable) throw new DOMException("Failed to open serial port.", "NetworkError");
      const make = () => { this.readable = new ReadableStream({ start: (c) => { window.receive = (d) => c.enqueue(new Uint8Array(d)); }, cancel: make }); };
      make();
      this.writable = new WritableStream({ write: (d) => window.chipWrite([...d]) });
    }
    async close() {
      if (!this.readable) throw new DOMException("The port is already closed.", "InvalidStateError");
      if (this.readable.locked || this.writable.locked) throw new TypeError("Cannot cancel a locked stream");
      this.readable = this.writable = null;
      window.receive = null;
    }
    async setSignals(s) {
      const change = {};
      if ("dataTerminalReady" in s) change.dtr = s.dataTerminalReady;
      if ("requestToSend" in s) change.rts = s.requestToSend;
      await window.chipSignals(change);
    }
  }
  const port = new Port();
  Object.defineProperty(Navigator.prototype, "serial", { configurable: true, value: {
    requestPort: async (o) => {
      window.wanted = o;
      if (window.refuse) throw new DOMException("No port selected by the user.", "NotFoundError");
      return port;
    },
    getPorts: async () => [port],
    addEventListener() {}, removeEventListener() {},
  } });
}

(async () => {
  const tmp = fs.mkdtempSync(os.tmpdir() + "/esp32-");
  const chip = new Chip(tmp);
  let browser;
  try {
    let base;
    {
      console.log("== LuCI");
      try { docker("rm", "-f", routerName); } catch { /* was not running */ }
      docker("run", "-d", "--name", routerName, "--privileged", "openwrt/rootfs:x86-64-25.12.6",
        "sh", "-c", "mkfifo /root/kmsg; exec 9<>/root/kmsg; mount --bind /root/kmsg /proc/kmsg; exec /sbin/init"); // an empty log of the kernel, see openwrt-updates.sh
      const address = docker("inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", routerName);
      const router = (command) => docker("exec", routerName, "sh", "-c", command);
      const until = async (check) => { for (let i = 0; ; i++) { try { return check(); } catch (e) { if (i > 40) throw e; } await sleep(250); } };
      await until(() => router('logread | grep "init complete"'));
      router(`uci -q delete network.@device[0]; uci set network.lan.device=eth0; uci set network.lan.proto=static; uci set network.lan.ipaddr=${address}/16; uci commit; /etc/init.d/network restart`);
      await until(() => router(`ip addr show eth0 | grep -F ${address}/ && netstat -lnt | grep :443`));
      await sleep(1000);
      base = `https://${address}/`;
      docker("cp", "-q", packages, routerName + ":/root/dist"); // /tmp is a file system of its own
      // the modules do not fit the kernel here and are not needed for the page
      fs.mkdirSync(tmp + "/empty");
      for (const name of ["kmod-wireguard", "kmod-usb-acm"]) {
        docker("run", "--rm", "-v", `${tmp}:${tmp}`, "alpine:3.23", "apk", "mkpkg", "--files", tmp + "/empty", "--output", `${tmp}/${name}.apk`, "--info", "name:" + name, "--info", "version:1-r1", "--info", "arch:noarch");
        docker("cp", "-q", `${tmp}/${name}.apk`, routerName + ":/root/dist/");
      }
      router("apk add --no-network --allow-untrusted --repositories-file /dev/null /root/dist/kmod-*.apk /root/dist/dualguard-1*.apk /root/dist/luci-app-dualguard-client-*.apk /root/dist/luci-i18n-dualguard-client-de-*.apk");
      router("uci set luci.main.lang=auto; uci commit luci; rm -f /tmp/luci-indexcache*");
      await sleep(2000); // rpcd restarts
    }

    browser = await playwright.chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
    const context = await browser.newContext({ viewport: { width: 1200, height: 1000 }, locale: "de-DE", ignoreHTTPSErrors: true, acceptDownloads: true });
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const shot = async (name) => { if (shots) { fs.mkdirSync(shots, { recursive: true }); await page.screenshot({ path: `${shots}/${name}.png` }); } };
    const open = () => page.goto(base + "cgi-bin/luci/admin/vpn/dualguard-client/esp32");
    const login = async () => {
      await page.goto(base + "cgi-bin/luci/");
      if (await page.locator("input[type=password]").count()) await page.locator("button.cbi-button-positive, input[type=submit], button[type=submit]").first().click();
      await page.waitForSelector("#mainmenu, header");
      await page.waitForTimeout(500);
      errors.length = 0; // LuCI itself causes some on its login page
    };
    const button = page.locator("button.important");
    const modal = page.locator("#modal_overlay .modal");

    console.log("== without HTTPS");
    const secure = base;
    base = base.replace("https:", "http:");
    await login();
    await open();
    const link = page.locator(".alert-message.warning a[href^='https:']");
    await link.waitFor();
    assert.equal(await link.getAttribute("href"), secure + "cgi-bin/luci/admin/vpn/dualguard-client/esp32");
    assert.equal(await button.count(), 0);
    await shot("esp32-http");
    base = secure;

    console.log("== with HTTPS, as the browser is");
    await login();
    await open();
    await button.waitFor(); // the real Web Serial of Chrome is there
    await shot("esp32");
    const [download] = await Promise.all([page.waitForEvent("download"), page.locator("a[download]").click()]);
    assert.match(download.suggestedFilename(), /^dualguard-key-esp32c3-\d+\.\d+\.\d+\.bin$/);
    assert.equal(fs.readFileSync(await download.path())[0], 0xe9);

    console.log("== writing");
    await page.exposeFunction("chipWrite", (data) => void chip.socket?.write(Buffer.from(data)));
    await page.exposeFunction("chipSignals", (change) => chip.signals(change));
    chip.receive = (data) => page.evaluate((d) => window.receive?.(d), data).catch(() => {});
    await page.addInitScript(imitateSerial);
    await page.route("**/dualguard-key-esp32c3.bin*", (route) => route.fulfill({ path: firmware }));
    chip.blank();
    await chip.start(false);
    await open();
    await button.click();
    await page.waitForFunction(() => parseInt(document.querySelector("#modal_overlay .cbi-progressbar")?.title) > 30, null, { timeout: 60000 });
    await shot("esp32-schreiben");
    await modal.getByText("ac0001020304").waitFor({ timeout: 90000 });
    await shot("esp32-fertig");
    assert.deepEqual(await page.evaluate(() => window.wanted), { filters: [{ usbVendorId: 0x303a, usbProductId: 0x1001 }] });
    assert(chip.starts.includes("download") && chip.starts.at(-1) === "program", String(chip.starts));
    const written = fs.readFileSync(firmware);
    assert(fs.readFileSync(tmp + "/flash").subarray(0, written.length).equals(written), "the flash has something else");
    await modal.locator("button.btn").click();

    console.log("== an update keeps the key");
    const answer = new Promise((done) => {
      let text = "";
      chip.socket.on("data", (d) => { const m = (text += d).match(/DG1 test (OK|ERR).*/); if (m) done(m[0]); });
    });
    chip.socket.write("\nDG1 test GENERATE 2048 BURN-EFUSE\n");
    assert.match(await answer, /OK key=2048/);
    await button.click();
    await modal.getByText("vorhandene Schlüssel ist noch da").waitFor({ timeout: 120000 });
    await modal.locator("button.btn").click();

    console.log("== errors");
    await page.evaluate(() => { window.refuse = true; });
    await button.click();
    await page.waitForTimeout(300);
    assert.equal(await modal.isVisible(), false);
    await page.evaluate(() => { window.refuse = false; window.busy = true; });
    await button.click();
    await modal.getByText("dialout").waitFor();
    await shot("esp32-belegt");
    assert.deepEqual(errors, []);
    console.log("OK");
  } finally {
    await browser?.close();
    chip.stop();
    if (!process.env.KEEP) try { docker("rm", "-f", routerName); } catch { /* did not start */ }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
})().catch((e) => { console.error(e); process.exit(1); });
