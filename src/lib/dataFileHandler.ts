export const EVTX_ERROR_MESSAGE = "EVTX binary files must be converted to JSON before uploading. Use a tool like evtx2json or EvtxECmd to convert.";

const EVTX_EXTENSIONS = [".evtx"];

export function isEvtxFile(file: { name: string; type: string }): boolean {
  const ext = file.name.toLowerCase().slice(file.name.lastIndexOf("."));
  if (EVTX_EXTENSIONS.includes(ext)) return true;
  if (file.type === "application/x-evtx") return true;
  return false;
}

/** EVTX files start with this signature, whatever their name. */
const EVTX_MAGIC = "ElfFile\0";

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

/** The text of a file of events, or null for a binary event log (EVTX), which has to be converted first. */
export async function handleDataFile(file: File): Promise<string | null> {
  if (isEvtxFile(file)) return null;
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (String.fromCharCode(...bytes.subarray(0, EVTX_MAGIC.length)) === EVTX_MAGIC) return null;
  return decodeText(bytes);
}
