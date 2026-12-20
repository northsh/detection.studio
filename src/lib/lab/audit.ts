/**
 * Linux audit records (auditd's log format). The kernel writes several records
 * per event, all with the same serial in msg=audit(<time>:<serial>): a SYSCALL,
 * and for a program run an EXECVE, a CWD and one PATH per file.
 */

export interface AuditRecord {
  type: string;
  /** Seconds since the epoch, with milliseconds. */
  time: number;
  serial: number;
  fields: Record<string, string>;
}

const HEADER = /^type=(\S+) msg=audit\((\d+(?:\.\d+)?):(\d+)\): ?(.*)$/s;
const PAIR = /([A-Za-z0-9_-]+)=("(?:[^"\\]|\\.)*"|'[^']*'|\S*)/g;

/** Fields the kernel hex-encodes when the value holds a space, a quote or a control character. */
const HEX_ENCODED = /^(a\d+|name|cwd|exe|comm|proctitle|cmd|data|path|dir|new|old|acct|key)$/;

function decodeHex(hex: string): string | null {
  if (hex.length < 2 || hex.length % 2 || !/^[0-9A-Fa-f]+$/.test(hex)) return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  // proctitle separates arguments with NUL
  return new TextDecoder().decode(bytes).replace(/\0+$/, "").replaceAll("\0", " ");
}

function value(type: string, key: string, raw: string): string {
  if (raw.startsWith('"') || raw.startsWith("'")) return raw.slice(1, -1);
  // An unquoted value in a string field is hex. The numeric a0..a3 of a SYSCALL record are not strings.
  if (HEX_ENCODED.test(key) && !(type === "SYSCALL" && /^a\d$/.test(key))) return decodeHex(raw) ?? raw;
  return raw;
}

/** Parse one audit log line. With log_format = ENRICHED, the translated fields (UID="root") follow a 0x1d byte. */
export function parseAuditLine(line: string): AuditRecord | null {
  const m = HEADER.exec(line.trim());
  if (!m) return null;
  const type = m[1];
  const fields: Record<string, string> = {};
  for (const [, key, raw] of m[4].replaceAll("\x1d", " ").matchAll(PAIR)) fields[key] = value(type, key, raw);
  return { type, time: Number(m[2]), serial: Number(m[3]), fields };
}

/** The event a Sigma rule with `service: auditd` reads: one per record, with the record type as a field. */
export function auditdEvent(record: AuditRecord): Record<string, unknown> {
  return { type: record.type, ...record.fields };
}

export interface ProcessCreation {
  Image: string;
  CommandLine: string;
  ProcessId: number;
  ParentProcessId: number;
  ParentImage?: string;
  ParentCommandLine?: string;
  User: string;
  CurrentDirectory?: string;
  /** The audit rule key that recorded it. */
  AuditKey?: string;
}

/**
 * Builds Sigma `process_creation` events from execve audit events: the SYSCALL
 * record gives the binary, the IDs and the user, the EXECVE record the
 * arguments. The parent's image and command line come from the earlier execve
 * of the parent PID, when this assembler saw one.
 */
export class ProcessAssembler {
  private serial = -1;
  private records: AuditRecord[] = [];
  private seen = new Map<number, { Image: string; CommandLine: string }>();

  /** Feed records in order. Returns an event when the record closes an execve event. */
  push(record: AuditRecord): ProcessCreation | null {
    let done: ProcessCreation | null = null;
    if (record.serial !== this.serial) {
      done = this.flush();
      this.serial = record.serial;
    }
    if (record.type !== "EOE") this.records.push(record);
    // PROCTITLE is the last record of an event (auditd does not log the kernel's EOE)
    if (record.type === "EOE" || record.type === "PROCTITLE") return this.flush() ?? done;
    return done;
  }

  /** Close the event being collected (the kernel sends EOE, but auditd does not log it). */
  flush(): ProcessCreation | null {
    const records = this.records;
    this.records = [];
    const syscall = records.find((r) => r.type === "SYSCALL");
    const execve = records.find((r) => r.type === "EXECVE");
    if (!syscall || !execve || syscall.fields.success === "no") return null;

    const argc = Number(execve.fields.argc ?? 0);
    const args: string[] = [];
    for (let i = 0; i < argc; i++) if (execve.fields[`a${i}`] !== undefined) args.push(execve.fields[`a${i}`]);
    const s = syscall.fields;
    const pid = Number(s.pid);
    const ppid = Number(s.ppid);
    const parent = this.seen.get(ppid);
    const event: ProcessCreation = {
      Image: s.exe ?? "",
      CommandLine: args.join(" "),
      ProcessId: pid,
      ParentProcessId: ppid,
      ...(parent ? { ParentImage: parent.Image, ParentCommandLine: parent.CommandLine } : {}),
      User: s.UID ?? s.uid ?? "",
      ...(records.find((r) => r.type === "CWD")?.fields.cwd ? { CurrentDirectory: records.find((r) => r.type === "CWD")!.fields.cwd } : {}),
      ...(s.key && s.key !== "(null)" ? { AuditKey: s.key } : {}),
    };
    this.seen.set(pid, { Image: event.Image, CommandLine: event.CommandLine });
    return event;
  }
}
