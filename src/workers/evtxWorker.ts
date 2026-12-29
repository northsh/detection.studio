/** Reads one Windows event log. The page starts it for a file and stops it afterwards, which frees the memory the file took */
import init, { parse } from "@/lib/evtx-wasm/pkg/evtx_wasm";
import { flattenWindowsJson } from "@/lib/windowsEvents";

self.onmessage = async (message: MessageEvent<ArrayBuffer>) => {
  try {
    await init();
    const log = parse(new Uint8Array(message.data));
    self.postMessage({ text: flattenWindowsJson(log.ndjson), records: log.records, unreadable: log.unreadable });
  } catch (e) {
    self.postMessage({ error: e instanceof Error ? e.message : String(e) });
  }
};
