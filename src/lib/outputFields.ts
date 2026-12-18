import { Token } from "prism-code-editor/prism";
type TokenStream = (string | Token)[];
import type { FieldMapping } from "@northsh/pysigma-node";

/** Token type given to field names in the SIEM output, so they can be clicked. */
export const FIELD_TOKEN = "ds-field";

function escape(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Characters of a name: letters and digits of any script, `_`, dots, @, $ and -. */
const NAME_CHAR = "[\\p{L}\\p{N}\\p{M}_.@$-]";

/** Regex matching any of the names as a whole word (dots, @ and $ count as part of a name). */
export function fieldPattern(names: string[]): RegExp | null {
  const unique = [...new Set(names.filter(Boolean))].sort((a, b) => b.length - a.length);
  if (!unique.length) return null;
  return new RegExp(`(?<!${NAME_CHAR})(?:${unique.map(escape).join("|")})(?!${NAME_CHAR})`, "gu");
}

function splitText(text: string, pattern: RegExp): TokenStream | null {
  pattern.lastIndex = 0;
  const parts: TokenStream = [];
  let last = 0;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text))) {
    if (match.index > last) parts.push(text.slice(last, match.index));
    parts.push(new Token(FIELD_TOKEN, match[0], match[0]));
    last = match.index + match[0].length;
  }
  if (!parts.length) return null;
  if (last < text.length) parts.push(text.slice(last));
  return parts;
}

/**
 * Wrap the field names in a Prism token stream (in place) so the output
 * editor renders them as `.token.ds-field` elements.
 */
export function markFieldTokens(tokens: TokenStream, names: string[]): void {
  const pattern = fieldPattern(names);
  if (pattern) mark(tokens, pattern);
}

function mark(tokens: TokenStream, pattern: RegExp): void {
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (typeof token === "string") {
      const parts = splitText(token, pattern);
      if (parts) {
        tokens.splice(i, 1, ...parts);
        i += parts.length - 1;
      }
    } else if (token.type !== FIELD_TOKEN) {
      if (typeof token.content === "string") {
        const parts = splitText(token.content, pattern);
        if (parts) token.content = parts;
      } else {
        mark(token.content, pattern);
      }
    }
  }
}

/** The rule field an output name belongs to. */
export function ruleFieldFor(output: string, fields: FieldMapping[]): FieldMapping | undefined {
  return fields.find((f) => f.outputs.includes(output)) ?? fields.find((f) => f.field === output);
}

/** Output names of every rule field. */
export function outputNames(fields: FieldMapping[]): string[] {
  return fields.flatMap((f) => f.outputs);
}
