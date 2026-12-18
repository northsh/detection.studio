/** @module autocomplete/sigma */

import { registerCompletions } from "prism-code-editor/autocomplete";
import type { Completion, CompletionSource } from "./types.ts";
import { optionsFromKeys } from "./utils.ts";

import {
  categoryValues,
  conditionPatterns,
  correlationConditionOperators,
  correlationFields,
  correlationTypeValues,
  detectionFields,
  filterFields,
  levelValues,
  logsourceFields,
  mitreTactics,
  pipelineFields,
  productValues,
  serviceValues,
  sigmaFields,
  sigmaModifiers,
  statusValues,
  timespanValues,
  windowsEventIds,
} from "./data.ts";
import type { PrismEditor } from "prism-code-editor";
import { PIPELINE_SCHEMA } from "../pipelineSchema";
import type { PipelineBlock } from "../pipelineSchemaTypes";
import { ITEM_KEYS } from "../validatePipeline";

/**
 * The list item the cursor is in, when it is typing a key of that item:
 * its `type:` value and the keys it already has.
 */
export function currentPipelineItem(before: string): { type?: string; keys: string[] } | null {
  const lines = before.split("\n");
  const current = lines[lines.length - 1];
  const column = (current.match(/^[\s-]*/) ?? [""])[0].length;
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i];
    const dash = line.match(/^(\s*)-\s+/);
    const indent = (line.match(/^\s*/) ?? [""])[0].length;
    if (dash && dash[0].length === column) {
      // Found the item start; collect its keys at this column
      const keys: string[] = [];
      let type: string | undefined;
      for (let j = i; j < lines.length; j++) {
        const text = j === i ? " ".repeat(column) + line.slice(column) : lines[j];
        if (j > i && /^\s*-\s/.test(text) && (text.match(/^\s*/) ?? [""])[0].length < column) break;
        const m = text.match(/^\s*([A-Za-z_][\w]*)\s*:\s*(.*)$/);
        if (!m || text.search(/\S/) !== column) continue;
        keys.push(m[1]);
        if (m[1] === "type") type = m[2].trim().replace(/^["']|["']$/g, "");
      }
      return { type, keys };
    }
    if (i < lines.length - 1 && line.trim() && indent < column && !dash) return null;
  }
  return null;
}

/** Which schema registry applies at the cursor, by the section it is in. */
function pipelineRegistry(before: string, inFinalizers: boolean): Record<string, PipelineBlock> {
  if (inFinalizers) return PIPELINE_SCHEMA.finalizers;
  if (isInSection(before, "rule_conditions")) return PIPELINE_SCHEMA.ruleConditions;
  if (isInSection(before, "detection_item_conditions")) return PIPELINE_SCHEMA.detectionItemConditions;
  if (isInSection(before, "field_name_conditions")) return PIPELINE_SCHEMA.fieldNameConditions;
  if (isInSection(before, "postprocessing")) return PIPELINE_SCHEMA.postprocessing;
  return PIPELINE_SCHEMA.transformations;
}

function shortDoc(block: PipelineBlock | undefined): string | undefined {
  if (!block?.doc) return undefined;
  const first = block.doc.split(/(?<=\.)\s/)[0];
  return first.length > 60 ? first.slice(0, 57) + "…" : first;
}

// Pattern to match field modifiers
const fieldModifierPattern = /([a-zA-Z0-9_]+)(\|[a-zA-Z0-9_]+)*:?\s*$/;

// Pattern to match indentation
const indentationPattern = /^(\s*)/;

// Determine if we're inside a specific section. With `topLevel`, only a
// section key at column 0 counts (a detection selection named `filter` is not
// a Sigma filter's `filter:` section).
function isInSection(before: string, sectionName: string, topLevel = false): boolean {
  const lines = before.split("\n");
  let inSection = false;
  let indentation = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const match = line.match(new RegExp(`^${topLevel ? "" : "\\s*"}${sectionName}\\s*:`));

    if (match) {
      inSection = true;
      indentation = (line.match(/^\s*/) || [""])[0].length;
      continue;
    }

    if (inSection) {
      const currentIndent = (line.match(/^\s*/) || [""])[0].length;
      // A blank line keeps the section open, except the cursor's own line,
      // whose indentation says where the cursor is.
      const isCursorLine = i === lines.length - 1;
      if ((line.trim() === "" && !isCursorLine) || currentIndent > indentation) {
        continue;
      } else {
        inSection = false;
      }
    }
  }

  return inSection;
}

// Extract the current line's indentation
function getIndentation(before: string): string {
  const lastLine = before.split("\n").pop() || "";
  const match = lastLine.match(indentationPattern);
  return match ? match[1] : "";
}

// Get detection section selection names (direct children of detection only)
function getSelectionNames(fullText: string): string[] {
  const lines = fullText.split("\n");
  const selectionNames: string[] = [];
  let inDetection = false;
  let detectionIndent = -1;
  let childIndent = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.match(/^\s*detection\s*:/)) {
      inDetection = true;
      detectionIndent = (line.match(/^\s*/) || [""])[0].length;
      childIndent = -1;
      continue;
    }

    if (!inDetection) continue;

    const currentIndent = (line.match(/^\s*/) || [""])[0].length;

    // Skip blank lines
    if (line.trim() === "") continue;

    // If we've returned to detection level or above, we've left the section
    if (currentIndent <= detectionIndent) {
      inDetection = false;
      continue;
    }

    // Determine the direct-child indent level from the first child we see
    if (childIndent === -1) {
      childIndent = currentIndent;
    }

    // Only extract keys at exactly the direct-child indent level
    if (currentIndent !== childIndent) continue;

    // Must be a key: value line (not condition, nor the timeframe setting)
    if (!line.match(/^\s*(condition|timeframe)\s*:/) && line.includes(":")) {
      const selectionName = line.trim().split(":")[0].trim();
      if (selectionName && !selectionNames.includes(selectionName)) {
        selectionNames.push(selectionName);
      }
    }
  }

  return selectionNames;
}

// Define context type for Sigma completions
interface SigmaCompletionContext {
  inLogsource: boolean;
  inDetection: boolean;
  inCorrelation: boolean;
  inFilter: boolean;
  inTransformations: boolean;
  inFinalizers: boolean;
  fieldModifier: string | null;
  selectionNames: string[];
  /** True when doc appears to be a pipeline file (has `transformations:` at top level) */
  isPipeline: boolean;
  /** The text before the cursor, from the start of the cursor's YAML document. */
  docBefore: string;
}

/** Start of the YAML document (`---`-separated) that `offset` is in. */
function documentStart(text: string, offset: number): number {
  const re = /^---[ \t]*(#.*)?$/gm;
  let start = 0;
  for (let m = re.exec(text); m && m.index < offset; m = re.exec(text)) {
    if (m.index + m[0].length <= offset) start = m.index + m[0].length;
  }
  return start;
}

/** The YAML document of `text` that `offset` is in. */
function currentDocument(text: string, offset: number): string {
  const start = documentStart(text, offset);
  const rest = text.slice(start);
  const end = rest.search(/^---[ \t]*(#.*)?$/m);
  return end === -1 ? rest : rest.slice(0, end);
}

// Extract context for Sigma completions
const sigmaContext = (context: any, editor: PrismEditor): SigmaCompletionContext => {
  const { before } = context;
  const fullText = editor.value;
  const docBefore = before.slice(documentStart(before, before.length));
  // A pipeline may have only postprocessing or finalizers
  const isPipeline = /^(transformations|postprocessing|finalizers)\s*:/m.test(fullText);
  return {
    inLogsource: isInSection(before, "logsource", true),
    inDetection: isInSection(before, "detection", true),
    inCorrelation: isInSection(before, "correlation", true),
    inFilter: isInSection(before, "filter", true),
    inTransformations: isInSection(before, "transformations", true),
    inFinalizers: isInSection(before, "finalizers", true),
    fieldModifier: (before.match(fieldModifierPattern) || [])[1] || null,
    // Only the selections of the rule the cursor is in, not of other documents
    selectionNames: getSelectionNames(currentDocument(fullText, before.length)),
    isPipeline,
    docBefore,
  };
};

/**
 * Helper: extract the current word being typed (identifier chars at end of lineBefore).
 * Returns [word, startOffset] where startOffset is the position in the document where the word starts.
 */
function getCurrentWord(lineBefore: string, pos: number): [string, number] {
  const match = lineBefore.match(/([a-zA-Z0-9_]*)$/);
  const word = match ? match[1] : "";
  return [word, pos - word.length];
}

/**
 * Helper: extract the value being typed after a colon.
 * Returns [value, startOffset] or null if not after a colon.
 */
function getValueAfterColon(lineBefore: string, pos: number): [string, number] | null {
  const match = lineBefore.match(/:\s*([a-zA-Z0-9_.]*)$/);
  if (!match) return null;
  const value = match[1];
  return [value, pos - value.length];
}

// Define completion sources
const sources: CompletionSource<SigmaCompletionContext>[] = [
  // Top-level field completions (Sigma rules / meta rules)
  (context, _) => {
    const { before, lineBefore, explicit, inLogsource, inDetection, inCorrelation, inFilter, inTransformations, inFinalizers, isPipeline } = context;
    const indent = getIndentation(before);

    // Don't offer top-level fields if we're inside any section
    if (inLogsource || inDetection || inCorrelation || inFilter || inTransformations || inFinalizers) return null;

    // Check if the line looks like a field name being typed (no colon yet on this line)
    if (lineBefore.includes(":")) return null;

    // Must be at top-level indentation (0)
    if (indent.length !== 0) return null;

    const [word, from] = getCurrentWord(lineBefore, context.pos);

    // Only trigger if explicitly requested or at least 1 char typed
    if (!explicit && word.length === 0) return null;

    // Choose field set based on document type
    const fields = isPipeline ? pipelineFields : sigmaFields;

    return {
      from,
      options: optionsFromKeys(fields, "property"),
    };
  },

  // Logsource field completions
  (context, _) => {
    const { lineBefore, inLogsource, explicit } = context;

    if (!inLogsource) return null;

    // Don't suggest field names if there's already a colon (user is typing a value)
    if (lineBefore.includes(":")) return null;

    const [word, from] = getCurrentWord(lineBefore, context.pos);
    if (!explicit && word.length === 0) return null;

    return {
      from,
      options: optionsFromKeys(logsourceFields, "property"),
    };
  },

  // Category value completions
  (context, _) => {
    const { lineBefore, inLogsource, explicit } = context;
    if (!inLogsource) return null;

    // Check if we're on a line with "category:"
    if (!lineBefore.match(/category\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;

    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: categoryValues.map((v) => ({ label: v, icon: "constant" })),
    };
  },

  // Product value completions
  (context, _) => {
    const { lineBefore, inLogsource, explicit } = context;
    if (!inLogsource) return null;

    if (!lineBefore.match(/product\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;

    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: productValues.map((v) => ({ label: v, icon: "constant" })),
    };
  },

  // Service value completions
  (context, _) => {
    const { lineBefore, inLogsource, explicit } = context;
    if (!inLogsource) return null;

    if (!lineBefore.match(/service\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;

    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: serviceValues.map((v) => ({ label: v, icon: "constant" })),
    };
  },

  // Level value completions
  (context, _) => {
    const { lineBefore, explicit } = context;

    // Only the rule's own level, not a detection field that happens to be called level
    if (!lineBefore.match(/^level\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;

    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: levelValues.map((v) => ({ label: v, icon: "enum" })),
    };
  },

  // Status value completions
  (context, _) => {
    const { lineBefore, explicit } = context;

    if (!lineBefore.match(/^status\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;

    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: statusValues.map((v) => ({ label: v, icon: "enum" })),
    };
  },

  // Tags completions (MITRE ATT&CK tactics)
  (context, _) => {
    const { before, lineBefore, explicit } = context;

    // Check if we're in a tags list item (line starts with "- " or "  - ")
    const tagItemMatch = lineBefore.match(/^\s*-\s+([a-zA-Z0-9_.]*)?$/);
    if (!tagItemMatch) return null;

    // Check that we're inside a tags section
    if (!isInSection(before, "tags", true)) return null;

    const word = tagItemMatch[1] || "";
    const from = context.pos - word.length;

    if (!explicit && word.length === 0) return null;

    return {
      from,
      options: mitreTactics.map((value) => ({
        label: value,
        icon: "constant",
      })),
    };
  },

  // Detection field completions (selection names, condition)
  (context, _) => {
    const { docBefore, lineBefore, inDetection, explicit } = context;

    if (!inDetection) return null;

    // Don't suggest field names if there's already a colon on this line
    if (lineBefore.includes(":")) return null;

    const [word, from] = getCurrentWord(lineBefore, context.pos);
    if (!explicit && word.length === 0) return null;

    // Exclude "condition" if this rule already has one
    const hasCondition = /^[ \t]+condition[ \t]*:/m.test(docBefore);
    const options = optionsFromKeys(detectionFields, "property");

    if (hasCondition) {
      return {
        from,
        options: options.filter((o) => o.label !== "condition"),
      };
    }

    return { from, options };
  },

  // Field modifiers (after | character)
  (context, _) => {
    const { lineBefore } = context;

    // Match when typing after a pipe: e.g. "FieldName|con" or "FieldName|contains|end"
    const modifierMatch = lineBefore.match(/([a-zA-Z0-9_]+(?:\|[a-zA-Z0-9_]+)*)\|([a-zA-Z0-9_]*)$/);
    if (!modifierMatch) return null;

    const partial = modifierMatch[2];
    const from = context.pos - partial.length;

    return {
      from,
      options: sigmaModifiers.map((value) => ({
        label: value,
        icon: "function",
      })),
    };
  },

  // Condition value completions
  (context, _) => {
    const { lineBefore, inDetection, selectionNames, explicit } = context;

    if (!inDetection) return null;

    // Check if we're on a condition line (after "condition:")
    if (!lineBefore.match(/condition\s*:/)) return null;

    const valueInfo = lineBefore.match(/condition\s*:\s*(.*)$/);
    if (!valueInfo) return null;

    const typed = valueInfo[1];

    // If nothing typed yet after the colon, offer full condition patterns
    if (typed.trim().length === 0) {
      if (!explicit) return null;
      return {
        from: context.pos,
        options: conditionPatterns.map((pattern) => ({
          label: pattern,
          icon: "keyword",
        })),
      };
    }

    // Otherwise, complete the last word/token being typed
    const lastWordMatch = typed.match(/([a-zA-Z0-9_*]*)$/);
    const lastWord = lastWordMatch ? lastWordMatch[1] : "";
    const from = context.pos - lastWord.length;

    if (!explicit && lastWord.length === 0) return null;

    // Offer condition keywords + actual selection names
    const conditionKeywords = ["and", "or", "not", "1", "any", "all", "of", "them"];
    const options: Completion[] = conditionKeywords.map((kw) => ({
      label: kw,
      icon: "keyword",
    }));

    // Add selection names and wildcard patterns
    selectionNames.forEach((name) => {
      options.push({ label: name, icon: "variable" });
    });

    // Add common wildcard patterns based on selection name prefixes
    const prefixes = new Set<string>();
    selectionNames.forEach((name) => {
      const match = name.match(/^([a-zA-Z]+)_/);
      if (match) prefixes.add(match[1]);
    });
    prefixes.forEach((prefix) => {
      options.push({ label: `${prefix}*`, icon: "variable" });
    });

    return { from, options };
  },

  // Windows Event ID completions
  (context, _) => {
    const { lineBefore, inDetection, explicit } = context;

    if (!inDetection) return null;

    if (!lineBefore.match(/EventID\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;

    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: windowsEventIds.map((id) => ({
        label: id,
        icon: "constant",
      })),
    };
  },

  // ── Correlation section completions ──

  // Correlation field names (direct children of `correlation:`)
  (context, _) => {
    const { lineBefore, inCorrelation, explicit } = context;
    if (!inCorrelation) return null;
    if (lineBefore.includes(":")) return null;

    const [word, from] = getCurrentWord(lineBefore, context.pos);
    if (!explicit && word.length === 0) return null;

    return {
      from,
      options: optionsFromKeys(correlationFields, "property"),
    };
  },

  // Correlation type value completions
  (context, _) => {
    const { lineBefore, inCorrelation, explicit } = context;
    if (!inCorrelation) return null;
    if (!lineBefore.match(/type\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;
    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: correlationTypeValues.map((v) => ({ label: v, icon: "enum" })),
    };
  },

  // Correlation timespan value completions
  (context, _) => {
    const { lineBefore, inCorrelation, explicit } = context;
    if (!inCorrelation) return null;
    if (!lineBefore.match(/timespan\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;
    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: timespanValues.map((v) => ({ label: v, icon: "constant" })),
    };
  },

  // Correlation generate value completions
  (context, _) => {
    const { lineBefore, inCorrelation, explicit } = context;
    if (!inCorrelation) return null;
    if (!lineBefore.match(/generate\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;
    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: [
        { label: "true", icon: "constant" },
        { label: "false", icon: "constant" },
      ],
    };
  },

  // Correlation condition operator completions (gte, gt, lte, lt, eq)
  (context, _) => {
    const { before, lineBefore, inCorrelation, explicit } = context;
    if (!inCorrelation) return null;

    // Must be inside the correlation > condition sub-section
    if (!isInSection(before, "condition")) return null;
    if (lineBefore.includes(":")) return null;

    const [word, from] = getCurrentWord(lineBefore, context.pos);
    if (!explicit && word.length === 0) return null;

    const options: Completion[] = correlationConditionOperators.map((op) => ({
      label: op,
      icon: "keyword",
    }));
    // The field of value_* correlations, and value_percentile's percentile
    options.push({ label: "field", icon: "property" }, { label: "percentile", icon: "property" });

    return { from, options };
  },

  // ── Filter section completions ──

  // Filter field names (direct children of `filter:`)
  (context, _) => {
    const { lineBefore, inFilter, explicit } = context;
    if (!inFilter) return null;
    if (lineBefore.includes(":")) return null;

    const [word, from] = getCurrentWord(lineBefore, context.pos);
    if (!explicit && word.length === 0) return null;

    return {
      from,
      options: optionsFromKeys(filterFields, "property"),
    };
  },

  // Filter condition value completions (not selection, selection, etc.)
  (context, _) => {
    const { lineBefore, inFilter, explicit } = context;
    if (!inFilter) return null;
    if (!lineBefore.match(/condition\s*:/)) return null;

    const valueInfo = lineBefore.match(/condition\s*:\s*(.*)$/);
    if (!valueInfo) return null;

    const typed = valueInfo[1];
    const lastWordMatch = typed.match(/([a-zA-Z0-9_*]*)$/);
    const lastWord = lastWordMatch ? lastWordMatch[1] : "";
    const from = context.pos - lastWord.length;

    if (!explicit && lastWord.length === 0) return null;

    const options: Completion[] = [
      { label: "not", icon: "keyword" },
      { label: "selection", icon: "variable" },
      { label: "and", icon: "keyword" },
      { label: "or", icon: "keyword" },
    ];

    return { from, options };
  },

  // Filter rules value completions
  (context, _) => {
    const { lineBefore, inFilter, explicit } = context;
    if (!inFilter) return null;
    if (!lineBefore.match(/rules\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;
    if (!explicit && value.length === 0) return null;

    return {
      from,
      options: [{ label: "any", icon: "keyword" }],
    };
  },

  // ── Pipeline section completions ──
  // Keys of the item under the cursor: a transformation, a condition or a
  // finalizer. Once the item has a `type`, only that type's parameters (and
  // the keys every item has) are offered.
  (context, _) => {
    const { before, lineBefore, inTransformations, inFinalizers, explicit } = context;
    const inPostprocessing = isInSection(before, "postprocessing");
    if (!inTransformations && !inFinalizers && !inPostprocessing) return null;
    if (lineBefore.includes(":")) return null;

    const [word, from] = getCurrentWord(lineBefore, context.pos);
    if (!explicit && word.length === 0) return null;
    const item = currentPipelineItem(before);
    if (!item) return null;

    const registry = pipelineRegistry(before, inFinalizers);
    const isCondition =
      registry === PIPELINE_SCHEMA.ruleConditions ||
      registry === PIPELINE_SCHEMA.detectionItemConditions ||
      registry === PIPELINE_SCHEMA.fieldNameConditions;
    const block = item.type ? registry[item.type] : undefined;
    const present = new Set(item.keys);
    const options: Completion[] = [];
    if (!present.has("type")) options.push({ label: "type", icon: "property", boost: 10 });
    for (const param of block?.params ?? []) {
      if (present.has(param.name)) continue;
      options.push({
        label: param.name,
        icon: "parameter",
        detail: (param.required ? "required · " : "") + param.type,
        boost: param.required ? 5 : 2,
      });
    }
    if (!isCondition && !inFinalizers) {
      const common = inPostprocessing ? ["id", "rule_conditions", "rule_cond_op", "rule_cond_not", "rule_cond_expr"] : ITEM_KEYS;
      for (const key of common) {
        if (key !== "type" && !present.has(key)) options.push({ label: key, icon: "property" });
      }
    }
    return options.length ? { from, options } : null;
  },

  // `type:` values for the item under the cursor
  (context, _) => {
    const { before, lineBefore, inTransformations, inFinalizers, explicit } = context;
    if (!inTransformations && !inFinalizers && !isInSection(before, "postprocessing")) return null;
    if (!lineBefore.match(/^[\s-]*type\s*:/)) return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;
    if (!explicit && value.length === 0) return null;

    const registry = pipelineRegistry(before, inFinalizers);
    return {
      from,
      options: Object.keys(registry).map((name) => ({ label: name, icon: "enum", detail: shortDoc(registry[name]) })),
    };
  },

  // Values of parameters with a fixed set of choices (Literal or bool)
  (context, _) => {
    const { before, lineBefore, inTransformations, inFinalizers, explicit } = context;
    if (!inTransformations && !inFinalizers && !isInSection(before, "postprocessing")) return null;
    const key = lineBefore.match(/^[\s-]*([A-Za-z_]\w*)\s*:/)?.[1];
    if (!key || key === "type") return null;

    const valueInfo = getValueAfterColon(lineBefore, context.pos);
    if (!valueInfo) return null;
    const [value, from] = valueInfo;
    if (!explicit && value.length === 0) return null;

    if (key.endsWith("_cond_op")) return { from, options: ["and", "or"].map((v) => ({ label: v, icon: "keyword" })) };
    if (key.endsWith("_cond_not")) return { from, options: ["true", "false"].map((v) => ({ label: v, icon: "keyword" })) };

    // The item's type is on an earlier line of the same item
    const lines = before.split("\n");
    const keyBefore = lines.slice(0, -1).join("\n") + "\n" + lineBefore.replace(/[A-Za-z_]\w*\s*:.*$/, "");
    const item = currentPipelineItem(keyBefore);
    const block = item?.type ? pipelineRegistry(before, inFinalizers)[item.type] : undefined;
    const param = block?.params.find((p) => p.name === key);
    if (!param?.values) return null;
    return { from, options: param.values.map((v) => ({ label: String(v), icon: "enum" })) };
  },
];

/**
 * Provides autocomplete suggestions for Sigma rules
 */
export const sigmaCompletion = {
  context: sigmaContext,
  sources: sources,
};

// Register sigma completions for YAML files

registerCompletions(["yaml"], sigmaCompletion);

// Export main entry point for the Sigma autocomplete feature
export { sigmaFields, sigmaModifiers } from "./data.ts";
