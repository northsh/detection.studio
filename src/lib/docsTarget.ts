/**
 * Target specs used by docs live blocks. Kept apart from docsEngine so that
 * components showing a target (SiemMark) do not pull the converter and the
 * YAML parser into the entry chunk.
 */

/** "kusto@microsoft_xdr" → { target: "kusto", pipelines: ["microsoft_xdr"] } */
export function parseTarget(spec: string): { target: string; pipelines: string[] } {
  const [target, ...pipelines] = spec.trim().split("@");
  return { target, pipelines: pipelines.flatMap((p) => p.split("+")).filter(Boolean) };
}
