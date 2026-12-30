// Bundles flasher.js into one file without anything from the Internet: npm run build -- OUTPUT
import { build } from "esbuild";
import { readFileSync } from "node:fs";

const licence = (path) => readFileSync(`node_modules/${path}`, "utf8").trim();
await build({
  entryPoints: ["flasher.js"],
  outfile: process.argv[2] ?? "dist/flasher.js",
  bundle: true,
  format: "esm",
  minify: true,
  target: "chrome100",
  banner: { js: `/*!
DualGuard flasher, https://github.com/majes-git/dualguard
It contains esptool-js, (c) Espressif Systems, Apache License 2.0, https://github.com/espressif/esptool-js,
esp-flasher-stub, (c) Espressif Systems, Apache License 2.0 or MIT, https://github.com/espressif/esp-flasher-stub,
atob-lite, MIT, and pako:

${licence("pako/LICENSE")}
*/` },
  plugins: [{
    name: "only the stub for the ESP32-C3",
    setup(b) {
      b.onResolve({ filter: /^esp-flasher-stub\// }, (a) => a.path.endsWith("/esp32c3.json") ? undefined : { path: a.path, namespace: "empty" });
      b.onLoad({ filter: /.*/, namespace: "empty" }, () => ({ contents: "{}", loader: "json" }));
    },
  }],
});
