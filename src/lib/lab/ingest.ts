/**
 * Turns the guest's syslog stream into the events Sigma rules read. One line
 * can yield up to three events: the syslog message, the audit record it
 * carries, and a process_creation event when the record closes an execve.
 */
import { parseSyslogLine, type SyslogMessage } from "./syslog";
import { ProcessAssembler, auditdEvent, parseAuditLine } from "./audit";

export type LabSource = "syslog" | "auditd" | "process_creation";

export interface LabEvent {
  /** Order of arrival, from 1. */
  id: number;
  /** RFC 3339, from the guest's clock. */
  time: string;
  source: LabSource;
  /** The syslog program name: sshd, sudo, crond, kernel. */
  app: string;
  /** The line as it left the guest. */
  raw: string;
  /** The fields a rule matches. */
  data: Record<string, unknown>;
  /** Set on the audit records of the runner's own marker command, which are not telemetry of the attack. */
  marker?: boolean;
}

/** The syslog tag of audit records (see lab/vm/rootfs/etc/rsyslog.conf). */
export const AUDIT_TAG = "audit";
/** The syslog tag the runner logs between scenario steps. */
export const MARKER_TAG = "lab-marker";

export class Ingest {
  nextId: number;
  private serial = -1;
  private current: LabEvent[] = [];
  private markerSerial = false;
  private lastTime = "";
  private processes = new ProcessAssembler();
  /** Lines that were not syslog (boot noise, a truncated line). */
  dropped = 0;

  constructor(firstId = 1) {
    this.nextId = firstId;
  }

  /** Parse one line from the serial port. */
  line(raw: string): LabEvent[] {
    const msg = parseSyslogLine(raw);
    if (!msg) {
      this.dropped++;
      return [];
    }
    if (msg.app === AUDIT_TAG) return this.audit(msg);
    return [
      {
        id: this.nextId++,
        time: msg.time,
        source: "syslog",
        app: msg.app,
        raw,
        data: { message: msg.message, program: msg.app, pid: msg.pid, facility: msg.facility, severity: msg.severity, hostname: msg.host },
      },
    ];
  }

  private audit(msg: SyslogMessage): LabEvent[] {
    const record = parseAuditLine(msg.message);
    if (!record) {
      this.dropped++;
      return [];
    }
    const time = new Date(record.time * 1000).toISOString();
    this.lastTime = time;
    const out: LabEvent[] = [];
    let previousWasMarker = false;
    if (record.serial !== this.serial) {
      previousWasMarker = this.markerSerial;
      this.serial = record.serial;
      this.current = [];
      this.markerSerial = false;
    }
    // The marker shows in the EXECVE record, after the event's SYSCALL record: flag those already sent too
    if (!this.markerSerial && record.type === "EXECVE" && Object.values(record.fields).includes(MARKER_TAG)) {
      this.markerSerial = true;
      for (const earlier of this.current) earlier.marker = true;
    }
    const process = (closed: object, marker: boolean): LabEvent => ({
      id: this.nextId++,
      time,
      source: "process_creation",
      app: AUDIT_TAG,
      raw: "",
      data: { ...closed },
      ...(marker ? { marker } : {}),
    });
    // An execve closes on its own last record (PROCTITLE), or, without one, when the next audit event starts
    const closed = this.processes.push(record);
    const ownLast = record.type === "PROCTITLE" || record.type === "EOE";
    if (closed && !ownLast) out.push(process(closed, previousWasMarker));
    const event: LabEvent = {
      id: this.nextId++,
      time,
      source: "auditd",
      app: AUDIT_TAG,
      raw: msg.message,
      data: auditdEvent(record),
      ...(this.markerSerial ? { marker: true } : {}),
    };
    this.current.push(event);
    out.push(event);
    if (closed && ownLast) out.push(process(closed, this.markerSerial));
    return out;
  }

  /** Close the execve still being collected (call once the stream is quiet). */
  flush(): LabEvent[] {
    const closed = this.processes.flush();
    return closed
      ? [{ id: this.nextId++, time: this.lastTime || new Date().toISOString(), source: "process_creation", app: AUDIT_TAG, raw: "", data: { ...closed } }]
      : [];
  }
}

const AUTH_FACILITIES = new Set(["auth", "authpriv"]);

/** The events a rule's logsource reads. A rule for another product reads none of them. */
export function eventsFor(logsource: { product?: string; category?: string; service?: string }, events: LabEvent[]): LabEvent[] {
  if (logsource.product && logsource.product !== "linux") return [];
  if (logsource.category === "process_creation") return events.filter((e) => e.source === "process_creation");
  if (logsource.category) return [];
  const service = logsource.service;
  if (service === "auditd") return events.filter((e) => e.source === "auditd");
  const syslog = events.filter((e) => e.source === "syslog");
  if (!service || service === "syslog") return syslog;
  if (service === "auth") return syslog.filter((e) => AUTH_FACILITIES.has(String(e.data.facility)));
  if (service === "cron") return syslog.filter((e) => e.app === "crond" || e.app === "cron" || e.data.facility === "cron");
  // OpenSSH 9.8 and later log sessions as sshd-session
  if (service === "sshd") return syslog.filter((e) => e.app.startsWith("sshd"));
  return syslog.filter((e) => e.app === service);
}
