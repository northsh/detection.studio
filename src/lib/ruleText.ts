/** The text of a published rule, from the publisher's repository or from this site for Labs */
import { rawUrl } from "@/lib/ruleSources";
import { versioned } from "@/lib/versioned";
import type { SigmaRule } from "@/stores/SigmaBrowserStore";

export async function fetchRuleText(rule: SigmaRule): Promise<string> {
  const plain = rawUrl(rule, import.meta.env.BASE_URL);
  const url = rule.source === "labs" ? versioned(plain) : plain;
  // A connection that drops once is common on a phone
  const response = await fetch(url).catch(() => fetch(url));
  if (!response.ok) throw new Error(`The publisher's file did not load: ${response.status} ${response.statusText}`);
  return response.text();
}
