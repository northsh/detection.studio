/**
 * Windows events as the flat objects Sigma rules read. Converters of event
 * logs (evtx_dump, SigmaHQ's test data, the EVTX reader here) keep the shape of
 * the XML: `{ "Event": { "System": { … }, "EventData": { … } } }`.
 */
type Fields = Record<string, unknown>;

const isObject = (v: unknown): v is Fields => !!v && typeof v === "object" && !Array.isArray(v);

/** `<EventID Qualifiers="0">4624</EventID>` is `{ "#attributes": …, "#text": 4624 }` */
const textOf = (value: unknown): unknown => (isObject(value) && "#text" in value ? value["#text"] : value);

/** An attribute, which some converters put under "#attributes" */
function attribute(element: unknown, name: string): unknown {
  if (!isObject(element)) return undefined;
  const attributes = element["#attributes"];
  return (isObject(attributes) ? attributes[name] : undefined) ?? element[name];
}

const SYSTEM = ["EventID", "Channel", "Computer", "Level", "Task", "Opcode", "Keywords", "EventRecordID"];

/** The event's own fields and the ones of its header, on one level. Anything that is not a Windows event stays as it is */
export function flattenWindowsEvent(event: unknown): unknown {
  if (!isObject(event)) return event;
  const inner = event.Event ?? event;
  if (!isObject(inner)) return event;
  const { System: system, EventData: data, UserData: user } = inner;
  if (!isObject(system) && !isObject(data)) return event;

  const flat: Fields = {};
  if (isObject(data))
    for (const [key, value] of Object.entries(data)) {
      // `<Data Name="Image">` as a list, the way Sysmon for Linux writes it
      const named = key === "Data" && Array.isArray(value) && value.every((v) => attribute(v, "Name"));
      if (named) for (const v of value) flat[String(attribute(v, "Name"))] = isObject(v) && !("#text" in v) ? "" : textOf(v);
      else if (key !== "#attributes") flat[key] = textOf(value);
    }
  // Some logs (1102, WMI activity) wrap their fields in an element of their own
  if (isObject(user))
    for (const [key, value] of Object.entries(user))
      if (isObject(value) && !("#text" in value)) {
        for (const [name, v] of Object.entries(value)) if (name !== "#attributes") flat[name] = textOf(v);
      } else if (key !== "#attributes") flat[key] = textOf(value);

  if (isObject(system)) {
    for (const key of SYSTEM) if (textOf(system[key]) != null) flat[key] = textOf(system[key]);
    const set = (key: string, value: unknown) => {
      if (value != null && value !== "") flat[key] = value;
    };
    set("Provider_Name", attribute(system.Provider, "Name"));
    set("TimeCreated", attribute(system.TimeCreated, "SystemTime"));
    set("SecurityUserID", attribute(system.Security, "UserID"));
    set("ExecutionProcessID", attribute(system.Execution, "ProcessID"));
    set("ExecutionThreadID", attribute(system.Execution, "ThreadID"));
  }
  return flat;
}

/**
 * Split concatenated JSON text into individual JSON strings.
 * Handles: single object, JSON array, NDJSON, and concatenated
 * pretty-printed JSON (e.g. `{ ... }\n{ ... }`).
 */
function splitJsonObjects(text: string): string[] {
  // First, try parsing as a single valid JSON value
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return parsed.map((o) => JSON.stringify(o));
    return [JSON.stringify(parsed)];
  } catch {
    // Not a single valid JSON value
  }

  // Try NDJSON: if every non-empty line parses independently
  const lines = text.split("\n").filter((l) => l.trim());
  const ndjsonAttempt: string[] = [];
  let isNdjson = true;
  for (const line of lines) {
    try {
      JSON.parse(line);
      ndjsonAttempt.push(line);
    } catch {
      isNdjson = false;
      break;
    }
  }
  if (isNdjson && ndjsonAttempt.length > 0) return ndjsonAttempt;

  // Concatenated pretty-printed JSON: use brace-depth tracking to
  // find boundaries between top-level objects.
  const objects: string[] = [];
  let depth = 0;
  let start = -1;
  let inString = false;
  let escape = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (escape) {
      escape = false;
      continue;
    }
    if (ch === "\\") {
      if (inString) escape = true;
      continue;
    }
    if (ch === '"') {
      inString = !inString;
      continue;
    }
    if (inString) continue;

    if (ch === "{") {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === "}") {
      depth--;
      if (depth === 0 && start >= 0) {
        objects.push(text.slice(start, i + 1));
        start = -1;
      }
    }
  }

  return objects.length > 0 ? objects : [text];
}

/** Windows events in any JSON layout as flat events, one per line */
export function flattenWindowsJson(text: string): string {
  return splitJsonObjects(text)
    .map((json) => {
      try {
        return JSON.stringify(flattenWindowsEvent(JSON.parse(json)));
      } catch {
        return json;
      }
    })
    .join("\n");
}
