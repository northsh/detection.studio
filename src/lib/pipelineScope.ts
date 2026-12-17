import * as yaml from "js-yaml";
import { DEFAULT_SIGMA_TARGETS } from "@northsh/pysigma-node/targets";

/**
 * Whether a pipeline file applies to the selected SIEM.
 *
 * A pipeline may list `allowed_backends`; when it does and the SIEM is not on
 * the list, the pipeline is skipped. The converter enforces the same rule for
 * conversion (pySigma itself does not); this lets sample-data evaluation skip
 * the pipeline too, so e.g. a Splunk CIM field mapping does not rename fields
 * while a Sysmon-shaped Elastic sample is evaluated.
 *
 * Entries match either the SIEM id (`opensearch`) or the pySigma backend name
 * (`opensearch_lucene`). Pipelines without the key, or that do not parse,
 * always apply, so the engines still report their parse errors.
 */
export function pipelineAppliesTo(pipelineYaml: string, siem: string | undefined): boolean {
  if (!siem) return true;
  let doc: unknown;
  try {
    doc = yaml.load(pipelineYaml);
  } catch {
    return true;
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return true;

  let allowed = (doc as Record<string, unknown>).allowed_backends;
  if (typeof allowed === "string") allowed = [allowed];
  if (!Array.isArray(allowed) || allowed.length === 0) return true;

  const plugin = DEFAULT_SIGMA_TARGETS.get(siem)?.plugin;
  return allowed.includes(siem) || (!!plugin && allowed.includes(plugin));
}
