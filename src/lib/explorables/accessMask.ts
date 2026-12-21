/** Process access rights in Sysmon event 10's GrantedAccess, for the docs' access mask explorer. */

export interface AccessRight {
  name: string;
  bit: number;
}

/** The process rights an LSASS access usually combines, from Microsoft's process security and access rights */
export const RIGHTS: AccessRight[] = [
  { name: "TERMINATE", bit: 0x1 },
  { name: "CREATE_THREAD", bit: 0x2 },
  { name: "VM_OPERATION", bit: 0x8 },
  { name: "VM_READ", bit: 0x10 },
  { name: "VM_WRITE", bit: 0x20 },
  { name: "DUP_HANDLE", bit: 0x40 },
  { name: "CREATE_PROCESS", bit: 0x80 },
  { name: "QUERY_INFORMATION", bit: 0x400 },
  { name: "QUERY_LIMITED_INFORMATION", bit: 0x1000 },
  { name: "SYNCHRONIZE", bit: 0x100000 },
];

export const VM_READ = 0x10;
export const ALL_ACCESS = 0x1fffff;

/** The masks on the field-availability page, with what asks for them */
export const PRESETS = [
  { mask: 0x1010, label: "0x1010", note: "Mimikatz sekurlsa" },
  { mask: 0x1418, label: "0x1418", note: "comsvcs MiniDump" },
  { mask: ALL_ACCESS, label: "0x1fffff", note: "PROCESS_ALL_ACCESS" },
  { mask: 0x101400, label: "0x101400", note: "query only" },
  { mask: 0x14c0, label: "0x14c0", note: "seclogon broker" },
];

/** As Sysmon writes it: lower-case hex, no padding */
export const toHex = (mask: number) => `0x${mask.toString(16)}`;

/** The page's regex: the second-to-last hex digit is odd */
export const READ_REGEX = /^0x[0-9a-f]*[13579bdf][0-9a-f]$/i;

export const bitTest = (mask: number) => (mask & VM_READ) !== 0;
export const regexTest = (hex: string) => READ_REGEX.test(hex);
/** An exact-value rule, the way a rule written from one tool's mask reads */
export const exactTest = (hex: string, value: string) => hex.toLowerCase() === value.toLowerCase();

/** The rights a mask holds, by name */
export const rightsOf = (mask: number) => (mask === ALL_ACCESS ? ["ALL_ACCESS"] : RIGHTS.filter((r) => mask & r.bit).map((r) => r.name));
