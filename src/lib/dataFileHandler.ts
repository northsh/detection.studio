import { flattenWindowsJson } from "@/lib/windowsEvents";
import { flattenRawLog, isRawLog } from "@/lib/rawLog";
import type { EvtxEvents } from "@/lib/evtx";

/** EVTX files start with this signature, whatever their name. */
const EVTX_MAGIC = "ElfFile\0";

export const isEvtx = (bytes: Uint8Array) => String.fromCharCode(...bytes.subarray(0, EVTX_MAGIC.length)) === EVTX_MAGIC;

/**
 * Text of a file in the encoding its byte order mark names: Windows
 * PowerShell 5 writes UTF-16 (`Out-File`, `>`), which reading as UTF-8
 * would garble. Without a BOM, UTF-8.
 */
export function decodeText(bytes: Uint8Array): string {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder("utf-16le").decode(bytes.subarray(2));
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder("utf-16be").decode(bytes.subarray(2));
  // The UTF-8 decoder drops a UTF-8 BOM
  return new TextDecoder("utf-8").decode(bytes);
}

/** JSON that keeps the shape of a Windows event's XML, as evtx_dump writes it */
const NESTED = /^\s*\[?\s*\{\s*"Event"\s*:\s*\{/;

/** The name of a log downloaded from a test's page, whose events get the same fields as through Open in Studio */
const LABS_LOG = /^T\d{4}(\.\d{3})?-\d+-.+-[0-9a-f]{8}\b.*\.jsonl$/;

const isGzip = (bytes: Uint8Array) => bytes[0] === 0x1f && bytes[1] === 0x8b;

async function gunzip(buffer: ArrayBuffer): Promise<ArrayBuffer> {
  try {
    return await new Response(new Blob([buffer]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
  } catch {
    throw new Error("This .gz file is damaged and cannot be unpacked.");
  }
}

export interface DataFile {
  text: string;
  /** Damaged EVTX records, which are left out */
  unreadable: number;
}

/** The events of a file as text the evaluator reads. Throws with the reason when there are none to read. */
export async function handleDataFile(file: File, readEvtx?: (bytes: ArrayBuffer) => Promise<EvtxEvents>): Promise<DataFile> {
  let buffer = await file.arrayBuffer();
  if (isGzip(new Uint8Array(buffer))) buffer = await gunzip(buffer);
  const bytes = new Uint8Array(buffer);
  const name = file.name.replace(/\.gz$/i, "");
  if (isEvtx(bytes)) {
    const log = await (readEvtx ?? (await import("@/lib/evtx")).readEvtx)(buffer);
    if (!log.text) throw new Error(log.records ? "None of the records in this event log can be read." : "This event log holds no events.");
    return { text: log.text, unreadable: log.unreadable };
  }
  if (/\.evtx$/i.test(name)) throw new Error("This file is named .evtx and holds something else.");
  const text = decodeText(bytes);
  if (LABS_LOG.test(name) || isRawLog(text)) {
    try {
      return { text: flattenRawLog(text), unreadable: 0 };
    } catch {
      // A line that is no JSON: the evaluator says which
    }
  }
  return { text: NESTED.test(text.slice(0, 200)) ? flattenWindowsJson(text) : text, unreadable: 0 };
}
