/**
 * Field-name lookup tables used by the example pipelines.
 *
 * Keys are the Sigma (Sysmon / Windows event log) field names rules are
 * written against; values are the matching field in each target schema. The
 * examples only map the fields the open rule actually uses, so these tables can
 * be generous without bloating the generated pipeline.
 */

/** Elastic Common Schema (Elastic Agent / Winlogbeat). */
export const ECS_FIELDS: Record<string, string> = {
  Image: "process.executable",
  CommandLine: "process.command_line",
  ParentImage: "process.parent.executable",
  ParentCommandLine: "process.parent.command_line",
  ProcessId: "process.pid",
  ParentProcessId: "process.parent.pid",
  CurrentDirectory: "process.working_directory",
  OriginalFileName: "process.pe.original_file_name",
  Company: "process.pe.company",
  Product: "process.pe.product",
  Description: "process.pe.description",
  Hashes: "process.hash.sha256",
  User: "user.name",
  IntegrityLevel: "winlog.event_data.IntegrityLevel",
  TargetFilename: "file.path",
  ImageLoaded: "file.path",
  TargetObject: "registry.path",
  Details: "registry.data.strings",
  DestinationIp: "destination.ip",
  DestinationPort: "destination.port",
  DestinationHostname: "destination.domain",
  SourceIp: "source.ip",
  SourcePort: "source.port",
  Protocol: "network.transport",
  QueryName: "dns.question.name",
  Computer: "host.name",
  ComputerName: "host.name",
  EventID: "event.code",
};

/** Splunk Common Information Model (Endpoint / Network data models). */
export const SPLUNK_CIM_FIELDS: Record<string, string> = {
  Image: "process_path",
  CommandLine: "process",
  ParentImage: "parent_process_path",
  ParentCommandLine: "parent_process",
  ProcessId: "process_id",
  ParentProcessId: "parent_process_id",
  CurrentDirectory: "process_current_directory",
  OriginalFileName: "original_file_name",
  IntegrityLevel: "process_integrity_level",
  Hashes: "process_hash",
  User: "user",
  TargetFilename: "file_path",
  ImageLoaded: "file_path",
  TargetObject: "registry_path",
  Details: "registry_value_data",
  DestinationIp: "dest_ip",
  DestinationPort: "dest_port",
  DestinationHostname: "dest",
  SourceIp: "src_ip",
  SourcePort: "src_port",
  Protocol: "transport",
  QueryName: "query",
  Computer: "dest",
  ComputerName: "dest",
  EventID: "signature_id",
};

/** Microsoft Defender XDR / Sentinel advanced hunting tables. */
export const DEFENDER_FIELDS: Record<string, string> = {
  Image: "FolderPath",
  CommandLine: "ProcessCommandLine",
  ParentImage: "InitiatingProcessFolderPath",
  ParentCommandLine: "InitiatingProcessCommandLine",
  ProcessId: "ProcessId",
  ParentProcessId: "InitiatingProcessId",
  OriginalFileName: "ProcessVersionInfoOriginalFileName",
  Company: "ProcessVersionInfoCompanyName",
  Product: "ProcessVersionInfoProductName",
  Description: "ProcessVersionInfoFileDescription",
  IntegrityLevel: "ProcessIntegrityLevel",
  Hashes: "SHA256",
  User: "AccountName",
  TargetFilename: "FolderPath",
  ImageLoaded: "FolderPath",
  TargetObject: "RegistryKey",
  Details: "RegistryValueData",
  DestinationIp: "RemoteIP",
  DestinationPort: "RemotePort",
  DestinationHostname: "RemoteUrl",
  SourceIp: "LocalIP",
  SourcePort: "LocalPort",
  Protocol: "Protocol",
  Computer: "DeviceName",
  ComputerName: "DeviceName",
};

/** Microsoft Sentinel SecurityEvent columns for Windows Security events (4688 and friends). */
export const SENTINEL_SECURITY_EVENT_FIELDS: Record<string, string> = {
  Image: "NewProcessName",
  ParentImage: "ParentProcessName",
  User: "SubjectUserName",
  ProcessId: "NewProcessId",
  ParentProcessId: "ProcessId",
  IntegrityLevel: "MandatoryLabel",
  ComputerName: "Computer",
};

/** Defender XDR advanced hunting table per Sigma log source category. */
export const DEFENDER_TABLES: Record<string, string> = {
  process_creation: "DeviceProcessEvents",
  image_load: "DeviceImageLoadEvents",
  file_event: "DeviceFileEvents",
  file_access: "DeviceFileEvents",
  file_change: "DeviceFileEvents",
  file_delete: "DeviceFileEvents",
  file_rename: "DeviceFileEvents",
  registry_add: "DeviceRegistryEvents",
  registry_delete: "DeviceRegistryEvents",
  registry_event: "DeviceRegistryEvents",
  registry_set: "DeviceRegistryEvents",
  network_connection: "DeviceNetworkEvents",
  dns_query: "DeviceNetworkEvents",
};

/** Sysmon event IDs per Sigma log source category. */
export const SYSMON_EVENT_IDS: Record<string, number | number[]> = {
  process_creation: 1,
  file_change: 2,
  network_connection: 3,
  process_termination: 5,
  driver_load: 6,
  image_load: 7,
  create_remote_thread: 8,
  raw_access_thread: 9,
  process_access: 10,
  file_event: 11,
  registry_add: 12,
  registry_delete: 12,
  registry_set: 13,
  registry_rename: 14,
  registry_event: [12, 13, 14],
  create_stream_hash: 15,
  pipe_created: [17, 18],
  wmi_event: [19, 20, 21],
  dns_query: 22,
  file_delete: [23, 26],
  clipboard_capture: 24,
  process_tampering: 25,
};

/** `CommandLine` → `command_line`, `DestinationIp` → `destination_ip`. */
export function snakeCase(field: string): string {
  return field
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/[\s.-]+/g, "_")
    .toLowerCase();
}
