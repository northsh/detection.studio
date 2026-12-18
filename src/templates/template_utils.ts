import * as yaml from "js-yaml";

export const indentString = (str: string, count: number, indent: string = " ") =>
  str.replace(/^/gm, indent.repeat(count));
export const dedentString = (str: string) => {
  const match = str.match(/^\s+/);
  if (!match) {
    return str;
  }
  const indent = match[0];
  return str.replace(new RegExp("^" + indent, "gm"), "");
};

/**
 * Parse the first YAML document of `content` as a plain object.
 *
 * Templates derive their output from whatever rule is currently open, and that
 * rule is often mid-edit — duplicated keys, bad indentation, a scalar instead of
 * a mapping. A template must never throw because of that, so any parse failure
 * (or a non-mapping document) yields `{}`.
 */
export const parseFirstYamlDocument = (content: string): Record<string, any> => {
  try {
    // Merge keys (`<<: *anchor`) work in pySigma, which reads rules with PyYAML
    const doc = yaml.loadAll(content, { schema: yaml.CORE_SCHEMA.withTags(yaml.mergeTag) })[0];
    return doc && typeof doc === "object" && !Array.isArray(doc)
      ? (doc as Record<string, any>)
      : {};
  } catch {
    return {};
  }
};
