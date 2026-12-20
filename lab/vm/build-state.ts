/**
 * Boots the lab guest from the files build.sh wrote, waits for the root shell
 * and saves the machine state as state.bin.zst. Run by build.sh.
 */
import { writeFileSync } from "node:fs";
import { zstdCompressSync, constants } from "node:zlib";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { V86 } from "v86";
import { LabVm } from "../../src/lib/lab/vm.ts";
import { VM_FILES } from "../../src/lib/lab/vmConfig.ts";

const out = resolve(process.argv[2] ?? "../../public/lab/vm");
const wasm = createRequire(import.meta.url).resolve("v86/build/v86.wasm");
const vm = new LabVm({ V86, wasm, base: out + "/" });

const started = Date.now();
let line = "";
vm.onTerminal = (byte) => {
  if (byte !== 10) return void (line += String.fromCharCode(byte));
  if (process.env.LAB_VERBOSE) console.log(line);
  line = "";
};

const timeout = setTimeout(() => {
  console.error("The guest did not reach a shell prompt in 15 minutes. Last output:", line);
  process.exit(1);
}, 15 * 60_000);

await vm.prompt();
console.log(`Shell prompt after ${Math.round((Date.now() - started) / 1000)} s`);

// Wait until syslog and the audit stream both work before saving
await vm.run("logger -t lab-boot ready");
await vm.waitFor((events) => events.some((e) => e.source === "syslog" && e.app === "lab-boot") && events.some((e) => e.source === "auditd"), 120_000);
await vm.run("sync; echo 3 > /proc/sys/vm/drop_caches; clear");
await new Promise((r) => setTimeout(r, 5000));

const state = new Uint8Array(await vm.emulator.save_state());
const packed = zstdCompressSync(state, { params: { [constants.ZSTD_c_compressionLevel]: 19 } });
writeFileSync(join(out, VM_FILES.state), packed);
clearTimeout(timeout);
console.log(`Saved ${VM_FILES.state}: ${(packed.length / 1e6).toFixed(1)} MB (${(state.length / 1e6).toFixed(0)} MB before compression)`);
process.exit(0);
