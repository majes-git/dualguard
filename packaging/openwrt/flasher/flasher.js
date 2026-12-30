// Writes the firmware to an ESP32-C3 over Web Serial and talks to it afterwards.
import { ESPLoader, Transport } from "esptool-js";

// the USB part of the chip, which boards with a separate USB chip do not show
export const filters = [{ usbVendorId: 0x303a, usbProductId: 0x1001 }];

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

const fail = (code, cause) => Object.assign(new Error(cause?.message ?? code, { cause }), { code });

// The version is in the description of the program, which starts at 0x10000.
export function version(image) {
  const start = 0x10020, view = new DataView(image.buffer, image.byteOffset, image.byteLength);
  if (image[0] !== 0xe9 || image.length < start + 48 || view.getUint32(start, true) !== 0xabcd5432) throw fail("image");
  return new TextDecoder().decode(image.subarray(start + 16, start + 48)).replace(/\0.*$/s, "");
}

// flash replaces the program. The image ends before the storage, so a key stays.
// Errors have a code: image, open, connect, chip or write.
export async function flash(port, image, progress = () => {}, log = () => {}) {
  version(image);
  const transport = new Transport(port);
  const loader = new ESPLoader({
    transport, baudrate: 115200, romBaudrate: 115200,
    terminal: { clean() {}, writeLine: log, write: log },
  });
  let step = "open";
  try {
    await port.open({ baudRate: 115200 }); // only to tell a busy port from a silent chip
    await port.close();
    step = "connect";
    await loader.connect();
    if (loader.chip.CHIP_NAME !== "ESP32-C3") throw fail("chip", new Error(loader.chip.CHIP_NAME));
    step = "write";
    await loader.runStub();
    await loader.writeFlash({
      fileArray: [{ data: image, address: 0 }],
      flashMode: "keep", flashFreq: "keep", flashSize: "keep", eraseAll: false, compress: true,
      reportProgress: (_, written, total) => progress(written / total),
    });
    await loader.after("hard_reset");
  } catch (e) {
    if (e.code && typeof e.code === "string") throw e;
    throw fail(/chip/i.test(e.name) || /unexpected chip/i.test(e.message) ? "chip" : step, e);
  } finally {
    await transport.disconnect().catch(() => {});
  }
}

// ask sends one request to the firmware and returns the values of its answer, or null.
async function ask(port, request, timeout) {
  const id = "web" + Math.random().toString(36).slice(2, 10);
  const writer = port.writable.getWriter();
  await writer.write(new TextEncoder().encode(`\nDG1 ${id} ${request}\n`));
  writer.releaseLock();
  const reader = port.readable.getReader();
  const timer = setTimeout(() => reader.cancel().catch(() => {}), timeout);
  const decoder = new TextDecoder();
  let text = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return null;
      text += decoder.decode(value, { stream: true });
      const answer = text.match(new RegExp(`^DG1 ${id} OK (.*)\\n`, "m"));
      if (answer) return Object.fromEntries(answer[1].trim().split(" ").map((w) => [w.slice(0, w.indexOf("=")), w.slice(w.indexOf("=") + 1)]));
    }
  } finally {
    clearTimeout(timer);
    reader.releaseLock();
  }
}

// info asks the firmware for its version and key. After a restart, the port can
// vanish for a moment and come back as another object.
export async function info(port, seconds = 10) {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(500)) {
    const ports = await navigator.serial.getPorts();
    const same = (p) => p.getInfo().usbVendorId === filters[0].usbVendorId && p.getInfo().usbProductId === filters[0].usbProductId;
    for (const p of new Set([port, ...ports.filter(same)])) {
      try {
        await p.open({ baudRate: 115200 });
        const answer = await ask(p, "INFO", 1000);
        if (answer) return answer;
      } catch {
        // not back yet
      } finally {
        await p.close().catch(() => {});
      }
    }
  }
  return null;
}
