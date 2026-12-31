/**
 * Which Sigma log sources a recorded event belongs to. Windows events say it
 * with their channel and ID, auditd records with their type, and Linux process
 * events with the fields they carry.
 */
type Event = Record<string, unknown>;

const SERVICES: [RegExp, string][] = [
  [/^Security$/i, "security"],
  [/^System$/i, "system"],
  [/^Application$/i, "application"],
  [/^Microsoft-Windows-Sysmon\/Operational$/i, "sysmon"],
  [/^(?:Microsoft-Windows-PowerShell|PowerShellCore)\/Operational$/i, "powershell"],
  [/^Windows PowerShell$/i, "powershell-classic"],
  [/^Microsoft-Windows-WMI-Activity\/Operational$/i, "wmi"],
  [/^Microsoft-Windows-Bits-Client\/Operational$/i, "bits-client"],
  [/^Microsoft-Windows-TaskScheduler\/Operational$/i, "taskscheduler"],
  [/^Microsoft-Windows-AppLocker\//i, "applocker"],
  [/^Microsoft-Windows-Windows Defender\/Operational$/i, "windefend"],
  [/^Microsoft-Windows-Windows Firewall With Advanced Security\//i, "firewall-as"],
];

const SYSMON: Record<number, string[]> = {
  1: ["process_creation"],
  2: ["file_change"],
  3: ["network_connection"],
  4: ["sysmon_status"],
  5: ["process_termination"],
  6: ["driver_load"],
  7: ["image_load"],
  8: ["create_remote_thread"],
  9: ["raw_access_thread"],
  10: ["process_access"],
  11: ["file_event"],
  12: ["registry_event"],
  13: ["registry_event", "registry_set"],
  14: ["registry_event", "registry_rename"],
  15: ["create_stream_hash"],
  16: ["sysmon_status"],
  17: ["pipe_created"],
  18: ["pipe_created"],
  19: ["wmi_event"],
  20: ["wmi_event"],
  21: ["wmi_event"],
  22: ["dns_query"],
  23: ["file_delete"],
  25: ["process_tampering"],
  26: ["file_delete"],
  27: ["file_block_executable"],
  28: ["file_block_shredding"],
  29: ["file_executable_detected"],
  255: ["sysmon_error"],
};

export interface EventLog {
  product: string;
  services: string[];
  categories: string[];
}

/** Folders that macOS has and Linux doesn't. Its events are named like Linux's, and only a program's start has a SigningId */
const MAC = /^\/(System|Library|Applications|Users|private)\//;
const fromMac = (event: Event) =>
  "SigningId" in event || [event.Image, event.TargetFilename, event.CurrentDirectory].some((path) => MAC.test(String(path ?? "")));

export function logOf(event: Event): EventLog {
  const channel = typeof event.Channel === "string" ? event.Channel : "";
  if (!channel) {
    const record = typeof event.type === "string";
    if (!record && fromMac(event)) {
      const other = "EventType" in event;
      return {
        product: "macos",
        services: other ? ["endpoint-security"] : [],
        categories: other ? [] : ["CommandLine" in event ? "process_creation" : "file_event"],
      };
    }
    return { product: "linux", services: record ? ["auditd"] : [], categories: !record && "Image" in event ? ["process_creation"] : [] };
  }
  const id = Number(event.EventID);
  const service = SERVICES.find(([name]) => name.test(channel))?.[1];
  let categories: string[] = [];
  if (service === "sysmon") {
    categories = SYSMON[id] ?? [];
    if (id === 12) categories = [...categories, /^Delete/i.test(String(event.EventType)) ? "registry_delete" : "registry_add"];
  } else if (service === "security" && id === 4688) categories = ["process_creation"];
  else if (service === "powershell") categories = id === 4104 ? ["ps_script"] : id === 4103 ? ["ps_module"] : [];
  else if (service === "powershell-classic") categories = id === 400 ? ["ps_classic_start"] : id === 600 ? ["ps_classic_provider_start"] : [];
  return { product: "windows", services: service ? [service] : [], categories };
}

export interface LogSource {
  product?: unknown;
  category?: unknown;
  service?: unknown;
}

/** Whether a rule for `source` reads events of `log`. A source that names nothing reads none */
export function reads(source: LogSource, log: EventLog): boolean {
  const { product, category, service } = source;
  if (!product && !category && !service) return false;
  return (
    (!product || String(product).toLowerCase() === log.product) &&
    (!category || log.categories.includes(String(category).toLowerCase())) &&
    (!service || log.services.includes(String(service).toLowerCase()))
  );
}

/** Recordings are published in five parts, so that a rule downloads the events it can read */
export const PARTS = ["process", "powershell", "windows", "linux", "macos"] as const;
export type Part = (typeof PARTS)[number];

export function partOf(log: EventLog): Part {
  if (log.product === "linux" || log.product === "macos") return log.product;
  if (log.categories.includes("process_creation")) return "process";
  return log.services.some((s) => s.startsWith("powershell")) ? "powershell" : "windows";
}

/** The parts that can hold events for a rule */
export function partsFor(source: LogSource): Part[] {
  const product = source.product ? String(source.product).toLowerCase() : "";
  const category = source.category ? String(source.category).toLowerCase() : "";
  const service = source.service ? String(source.service).toLowerCase() : "";
  if (!product && !category && !service) return [];
  if (product && !["windows", "linux", "macos"].includes(product)) return [];
  const mac: Part[] = (category && !["process_creation", "file_event"].includes(category)) || (service && service !== "endpoint-security") ? [] : ["macos"];
  if (product === "macos") return mac;
  const linux: Part[] = product === "windows" || (category && category !== "process_creation") || (service && service !== "auditd") ? [] : ["linux"];
  if (product === "linux") return linux;
  let windows: Part[] = ["process", "powershell", "windows"];
  if (category === "process_creation") windows = ["process"];
  else if (category.startsWith("ps_")) windows = ["powershell"];
  else if (category) windows = Object.values(SYSMON).flat().concat("registry_add", "registry_delete").includes(category) ? ["windows"] : [];
  else if (service.startsWith("powershell")) windows = ["powershell"];
  // 4688 and Sysmon 1 are kept with the process events
  else if (service === "security" || service === "sysmon") windows = ["process", "windows"];
  else if (service) windows = SERVICES.some(([, s]) => s === service) ? ["windows"] : [];
  return [...windows, ...linux, ...(product ? [] : mac)];
}
