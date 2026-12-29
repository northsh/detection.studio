/** Windows event logs (.evtx) as flat events, one JSON object per line */
export interface EvtxEvents {
  text: string;
  records: number;
  /** Damaged records, which are left out */
  unreadable: number;
}

export function readEvtx(bytes: ArrayBuffer): Promise<EvtxEvents> {
  const worker = new Worker(new URL("../workers/evtxWorker.ts", import.meta.url), { type: "module" });
  return new Promise<EvtxEvents>((resolve, reject) => {
    worker.onmessage = ({ data }: MessageEvent<EvtxEvents & { error?: string }>) => (data.error ? reject(new Error(data.error)) : resolve(data));
    worker.onerror = (e) => reject(new Error(e.message || "The EVTX reader did not load."));
    worker.postMessage(bytes, [bytes]);
  }).finally(() => worker.terminate());
}
