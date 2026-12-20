/** RFC 5424 lines, as rsyslog's RSYSLOG_SyslogProtocol23Format writes them to the lab guest's second serial port. */

export interface SyslogMessage {
  facility: string;
  severity: string;
  /** RFC 3339 timestamp from the guest's clock. */
  time: string;
  host: string;
  app: string;
  pid: string | null;
  message: string;
}

const FACILITIES = [
  "kern",
  "user",
  "mail",
  "daemon",
  "auth",
  "syslog",
  "lpr",
  "news",
  "uucp",
  "cron",
  "authpriv",
  "ftp",
  "ntp",
  "audit",
  "alert",
  "clock",
  "local0",
  "local1",
  "local2",
  "local3",
  "local4",
  "local5",
  "local6",
  "local7",
];
const SEVERITIES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];

// <PRI>1 TIMESTAMP HOST APP PROCID MSGID STRUCTURED-DATA MSG
const LINE = /^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(.*)$/s;

const nil = (v: string) => (v === "-" ? null : v);

/** Parse one line. Returns null for anything else the serial port carries (boot noise, a partial line). */
export function parseSyslogLine(line: string): SyslogMessage | null {
  const m = LINE.exec(line.replace(/\r$/, ""));
  if (!m) return null;
  const pri = Number(m[1]);
  if (pri > 191) return null;
  return {
    facility: FACILITIES[pri >> 3],
    severity: SEVERITIES[pri & 7],
    time: m[2],
    host: m[3],
    app: nil(m[4]) ?? "",
    pid: nil(m[5]),
    message: m[8].replace(/^ /, ""),
  };
}

/** Splits a byte stream into lines. The serial port delivers one byte at a time. */
export class LineBuffer {
  private bytes: number[] = [];
  private decoder = new TextDecoder();
  constructor(private onLine: (line: string) => void) {}

  push(byte: number) {
    if (byte === 10) {
      const line = this.decoder.decode(new Uint8Array(this.bytes));
      this.bytes = [];
      if (line.trim()) this.onLine(line);
    } else this.bytes.push(byte);
  }
}
