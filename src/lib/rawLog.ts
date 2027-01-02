/**
 * The raw log of a Labs run as the flat events Sigma rules read, the way Labs
 * reads it (collection/evidence.py and eslogger.py there). Windows events lose
 * their XML shape, the audit records of an execve also become one
 * process_creation event, and eslogger's messages get the fields of Sigma's
 * macOS rules.
 */
import { flattenWindowsEvent } from "./windowsEvents";

type Fields = Record<string, any>;

const present = (fields: Fields): Fields => Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== undefined && v !== null));

function windowsEvent(raw: Fields): Fields {
  const event = flattenWindowsEvent(raw) as Fields;
  // Classic logs do not name their values. Rules search them all as one field
  if (Array.isArray(event.Data)) event.Data = event.Data.join("\n");
  if (event.Channel === "Security" && event.EventID === 4688)
    for (const [name, old] of [
      ["Image", "NewProcessName"],
      ["ParentImage", "ParentProcessName"],
      ["User", "SubjectUserName"],
    ])
      if (event[old]) event[name] = event[old];
  return event;
}

/** auditd writes a long command as several EXECVE records, and a long argument in pieces over them */
function wholeCommands(records: Fields[]): Fields[] {
  const out: Fields[] = [];
  const first = new Map<string, Fields>();
  for (const record of records) {
    if (record.type !== "EXECVE") {
      out.push(record);
      continue;
    }
    const key = `${record.timestamp}:${record.serial}`;
    const start = first.get(key);
    if (start) {
      for (const [name, value] of Object.entries(record)) if (/^a\d+$/.test(name)) start[name] = `${start[name] ?? ""}${value}`;
      continue;
    }
    const copy = { ...record };
    first.set(key, copy);
    out.push(copy);
  }
  return out;
}

/** The records, each execve followed by its process_creation event */
function auditEvents(raw: Fields[]): Fields[] {
  const calls = new Map<string, Fields>();
  const processes = new Map<unknown, Fields>();
  const key = (r: Fields) => `${r.timestamp}:${r.serial}`;
  const records = wholeCommands(raw);
  for (const r of records) if (r.type === "SYSCALL" && !calls.has(key(r))) calls.set(key(r), r);
  return records.flatMap((record) => {
    const call = record.type === "EXECVE" ? calls.get(key(record)) : undefined;
    if (call?.success !== "yes") return [record];
    const args = Array.from({ length: Number(record.argc ?? 0) }, (_, i) => record[`a${i}`]).filter((a) => a !== undefined);
    const parent = processes.get(call.ppid);
    const event = present({
      timestamp: call.timestamp,
      Image: call.exe,
      CommandLine: args.join(" "),
      User: call.UID || call.uid,
      LogonUser: call.AUID || call.auid,
      ProcessId: call.pid,
      ParentProcessId: call.ppid,
      ParentImage: parent?.Image,
      ParentCommandLine: parent?.CommandLine,
    });
    processes.set(call.pid, event);
    return [record, event];
  });
}

/** The path of a file, or of the place where one is about to be made */
function pathOf(node: Fields | undefined): string | undefined {
  if (!node || typeof node !== "object") return undefined;
  if (node.path) return node.path;
  if (node.existing_file) return node.existing_file.path;
  if (node.new_path) return `${node.new_path.dir?.path ?? ""}/${node.new_path.filename ?? ""}`;
  return undefined;
}

const account = (id: unknown) => (id === 0 ? "root" : id === undefined ? undefined : String(id));

function macEvents(records: Fields[]): Fields[] {
  const processes = new Map<unknown, Fields>();
  return records.flatMap((record) => {
    const [kind, content] = Object.entries(record.event as Fields)[0];
    const body: Fields = content ?? {};
    const actor: Fields = record.process;
    const pid = actor.audit_token?.pid;
    const own = { timestamp: record.time, ProcessId: pid, User: account(actor.audit_token?.euid), Image: pathOf(actor.executable) };
    if (!processes.has(pid)) processes.set(pid, { Image: own.Image });
    if (kind === "fork") {
      processes.set(body.child?.audit_token?.pid, { ...processes.get(pid) });
      return [];
    }
    if (kind === "exec") {
      const target: Fields = body.target ?? {};
      const parent = actor.original_ppid || actor.ppid;
      const event = present({
        ...own,
        Image: pathOf(target.executable),
        CommandLine: (body.args ?? []).join(" "),
        CurrentDirectory: pathOf(body.cwd),
        User: account((target.audit_token ?? actor.audit_token)?.euid),
        ParentProcessId: parent,
        ParentImage: processes.get(parent)?.Image,
        ParentCommandLine: processes.get(parent)?.CommandLine,
        SigningId: target.signing_id,
      });
      processes.set(pid, { Image: event.Image, CommandLine: event.CommandLine });
      return [event];
    }
    if (kind === "clone")
      return [
        present({ ...own, TargetFilename: pathOf({ new_path: { dir: body.target_dir, filename: body.target_name } }), SourceFilename: pathOf(body.source) }),
      ];
    if (kind === "create" || kind === "rename") return [present({ ...own, TargetFilename: pathOf(body.destination), SourceFilename: pathOf(body.source) })];
    if (kind === "unlink") return [present({ ...own, TargetFilename: pathOf(body.target) })];
    return [present({ ...own, EventType: kind, TargetFilename: pathOf(body.target), [kind]: body })];
  });
}

const isAudit = (e: Fields) => typeof e.type === "string" && "serial" in e;
const isMac = (e: Fields) => !!e.event && !!e.process && "mach_time" in e;

/** Whether the first line is a record of auditd or eslogger as Labs stores it */
export function isRawLog(text: string): boolean {
  try {
    const first = JSON.parse(text.trimStart().split("\n", 1)[0]);
    return isAudit(first) || isMac(first);
  } catch {
    return false;
  }
}

/** One raw event per line in, one flat event per line out */
export function flattenRawLog(text: string): string {
  const raw: Fields[] = text
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line));
  const time = (e: Fields) => {
    const at = e.timestamp ?? e.TimeCreated;
    return typeof at === "number" ? at * 1000 : Date.parse(at);
  };
  const groups = [
    auditEvents(raw.filter(isAudit)),
    macEvents(raw.filter(isMac)),
    raw.filter((e) => !isAudit(e) && !isMac(e)).map((e) => ("Event" in e ? windowsEvent(e) : e)),
  ].filter((g) => g.length);
  const events = groups.flat();
  // Several sensors on one machine: by time. An event without one stays behind the event before it
  if (groups.length > 1) {
    let last = 0;
    const at = new Map(events.map((e) => [e, (last = time(e) || last)]));
    events.sort((a, b) => at.get(a)! - at.get(b)!);
  }
  return events.map((e) => JSON.stringify(e)).join("\n");
}
