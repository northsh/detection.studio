import { describe, expect, it } from "bun:test";
import { handleDataFile } from "@/lib/dataFileHandler";

const read = async (file: File) => (await handleDataFile(file)).text;

function mockFile(name: string, type: string, content = ""): File {
  return new File([content], name, { type });
}

describe("dataFileHandler", () => {
  describe("handleDataFile", () => {
    it("refuses an .evtx file that holds something else", async () => {
      await expect(handleDataFile(mockFile("events.evtx", "application/x-evtx", "text"))).rejects.toThrow(".evtx");
    });

    it("lifts the fields out of a Windows event in the shape of its XML", async () => {
      const event = { Event: { System: { EventID: 1, Channel: "Security" }, EventData: { Image: "whoami.exe" } } };
      const flat = { Image: "whoami.exe", EventID: 1, Channel: "Security" };
      for (const text of [JSON.stringify(event), JSON.stringify([event]), JSON.stringify(event, null, 2)])
        expect(JSON.parse(await read(mockFile("events.json", "application/json", text)))).toEqual(flat);
      expect((await read(mockFile("events.ndjson", "", `${JSON.stringify(event)}\n${JSON.stringify(event)}\n`))).split("\n").map((l) => JSON.parse(l))).toEqual(
        [flat, flat],
      );
    });

    it("reads CSV file as text", async () => {
      const csvContent = "EventID,Image\n1,C:\\Windows\\System32\\whoami.exe\n";
      const file = mockFile("events.csv", "text/csv", csvContent);
      const result = await read(file);
      expect(result).toBe(csvContent);
    });

    it("reads JSON file as text", async () => {
      const jsonContent = JSON.stringify([{ EventID: 1, Image: "whoami.exe" }]);
      const file = mockFile("events.json", "application/json", jsonContent);
      const result = await read(file);
      expect(result).toBe(jsonContent);
    });

    it("reads JSONL file as text", async () => {
      const jsonlContent = '{"EventID":1,"Image":"whoami.exe"}\n{"EventID":2,"Image":"cmd.exe"}\n';
      const file = mockFile("events.jsonl", "application/jsonl", jsonlContent);
      const result = await read(file);
      expect(result).toBe(jsonlContent);
    });

    it("reads NDJSON file as text", async () => {
      const ndjsonContent = '{"EventID":1}\n{"EventID":2}\n';
      const file = mockFile("events.ndjson", "application/x-ndjson", ndjsonContent);
      const result = await read(file);
      expect(result).toBe(ndjsonContent);
    });

    it("handles empty CSV file", async () => {
      const file = mockFile("empty.csv", "text/csv", "");
      const result = await read(file);
      expect(result).toBe("");
    });

    it("handles CSV with UTF-8 BOM (BOM stripped by File.text())", async () => {
      const csvContent = "\uFEFFEventID,Image\n1,whoami.exe\n";
      const file = mockFile("events.csv", "text/csv", csvContent);
      const result = await read(file);
      expect(result).toBe("EventID,Image\n1,whoami.exe\n");
    });

    it("handles large CSV content", async () => {
      const header = "EventID,Image,CommandLine,ParentImage,Timestamp";
      const rows = Array.from(
        { length: 1000 },
        (_, i) => `${i},C:\\Windows\\System32\\svchost.exe,-k netsvcs,C:\\Windows\\System32\\cmd.exe,2026-05-31T00:00:${String(i % 60).padStart(2, "0")}Z`,
      );
      const csvContent = [header, ...rows].join("\n");
      const file = mockFile("large.csv", "text/csv", csvContent);
      const result = await read(file);
      expect(result).toBe(csvContent);
      expect(result!.split("\n").length).toBe(1001);
    });
  });
});

/** The bytes of `text` in an encoding, with its BOM. */
function encoded(text: string, encoding: "utf-8" | "utf-8-bom" | "utf-16le" | "utf-16be"): Uint8Array<ArrayBuffer> {
  if (encoding === "utf-8") return new Uint8Array(new TextEncoder().encode(text));
  if (encoding === "utf-8-bom") return new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(text)]);
  const out = [encoding === "utf-16le" ? 0xff : 0xfe, encoding === "utf-16le" ? 0xfe : 0xff];
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    out.push(...(encoding === "utf-16le" ? [c & 0xff, c >> 8] : [c >> 8, c & 0xff]));
  }
  return new Uint8Array(out);
}

describe("handleDataFile encodings", () => {
  const samples = ['[{"EventID":4688,"Image":"C:\\\\Windows\\\\whoami.exe"}]', '{"User":"Jürgen"}\n{"User":"李"}\n', "EventID,Image\n1,ü✓\n", "", "😀 astral"];
  it.each((["utf-8", "utf-8-bom", "utf-16le", "utf-16be"] as const).flatMap((encoding) => samples.map((text) => [encoding, text] as const)))(
    "reads %s %j",
    async (encoding, text) => {
      const result = await read(new File([encoded(text, encoding)], "events.json", { type: "application/json" }));
      expect(result).toBe(text);
    },
  );

  it("UTF-16 JSON parses after reading", async () => {
    const json = JSON.stringify([{ EventID: 1, User: "SYSTEM" }]);
    const result = await read(new File([encoded(json, "utf-16le")], "ps.json", { type: "" }));
    expect(JSON.parse(result!)).toEqual([{ EventID: 1, User: "SYSTEM" }]);
  });
});

describe("handleDataFile EVTX content", () => {
  const evtx = (name: string, type: string) => new File([new Uint8Array([...new TextEncoder().encode("ElfFile"), 0, 1, 2, 3, 0xff])], name, { type });
  it.each([
    ["events.json", "application/json"],
    ["export", ""],
    ["Security.evtx", ""],
  ])("reads an EVTX file named %j (%j) by its signature", async (name, type) => {
    const file = await handleDataFile(evtx(name, type), async (bytes) => ({ text: `{"size":${bytes.byteLength}}`, records: 3, unreadable: 2 }));
    expect(file).toEqual({ text: '{"size":12}', unreadable: 2 });
  });

  it("says when a log holds no events, or none that can be read", async () => {
    await expect(handleDataFile(evtx("a.evtx", ""), async () => ({ text: "", records: 0, unreadable: 0 }))).rejects.toThrow("no events");
    await expect(handleDataFile(evtx("a.evtx", ""), async () => ({ text: "", records: 4, unreadable: 4 }))).rejects.toThrow("None of the records");
  });

  it.each(["ElfFile", "ElfFile without the NUL", "Elf", "elffile\0"])("reads %j as text", async (text) => {
    expect(await read(new File([text], "x.txt", { type: "text/plain" }))).toBe(text);
  });
});

describe("handleDataFile gzip", () => {
  const gz = (content: string | Uint8Array<ArrayBuffer>, name = "events.json.gz") => new File([Bun.gzipSync(content)], name, { type: "application/gzip" });
  const lines = (...events: object[]) => events.map((e) => JSON.stringify(e)).join("\n") + "\n";

  it.each([
    ["events.json.gz", '[{"EventID":1}]'],
    ["events.jsonl.gz", '{"EventID":1}\n{"EventID":2}\n'],
    ["events.csv.gz", "EventID,Image\n1,whoami.exe\n"],
    ["renamed.json", '{"User":"Jürgen"}'],
  ])("unpacks %s", async (name, text) => {
    expect(await read(gz(text, name))).toBe(text);
  });

  it("unpacks an event log", async () => {
    const log = new Uint8Array([...new TextEncoder().encode("ElfFile"), 0, 1, 2]);
    const file = await handleDataFile(gz(log, "Security.evtx.gz"), async (bytes) => ({ text: `{"size":${bytes.byteLength}}`, records: 1, unreadable: 0 }));
    expect(file.text).toBe('{"size":10}');
  });

  it("says when the file is damaged", async () => {
    const whole = Bun.gzipSync(lines({ EventID: 1 }));
    await expect(handleDataFile(new File([whole.slice(0, 12)], "events.json.gz"))).rejects.toThrow("damaged");
  });

  const execve = [
    { type: "SYSCALL", serial: 7, timestamp: 1, success: "yes", exe: "/usr/bin/id", pid: 5, ppid: 4 },
    { type: "EXECVE", serial: 7, timestamp: 1, argc: 2, a0: "id", a1: "-u" },
  ];
  it("reads a raw log of Labs as Open in Studio does, packed or not", async () => {
    const text = lines(...execve);
    for (const file of [gz(text, "T1033-2-ubuntu-24.04-labs-audit-05a765ef.jsonl.gz"), mockFile("audit.jsonl", "", text)]) {
      const events = (await read(file)).split("\n").map((l) => JSON.parse(l));
      expect(events).toContainEqual(expect.objectContaining({ Image: "/usr/bin/id", CommandLine: "id -u" }));
    }
    const started = { Event: { System: { EventID: 4688, Channel: "Security" }, EventData: { NewProcessName: "C:\\whoami.exe" } } };
    const name = "T1033-1-windows-11-audit-05a765ef.jsonl.gz";
    expect(JSON.parse(await read(gz(lines(started), name))).Image).toBe("C:\\whoami.exe");
    expect(JSON.parse(await read(gz(lines(started), "mine.jsonl.gz"))).Image).toBeUndefined();
  });

  it("keeps a raw log with a broken line as it is", async () => {
    const text = `${JSON.stringify(execve[0])}\n{"type":`;
    expect(await read(mockFile("audit.jsonl", "", text))).toBe(text);
  });
});
