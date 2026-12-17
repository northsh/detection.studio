import { describe, it, expect } from "vitest";
import { conditionIdentifiers, validateSigmaRule } from "@/lib/sigma/autocomplete/validateRule";

const rule = (condition: string, extra = "") => `title: Test
logsource:
  product: windows
detection:
  selection:
    Image: a
  filter_main:
    User: b
  filter_optional:
    User: c
${extra}  condition: ${condition}
`;

describe("conditionIdentifiers", () => {
  it.each([
    ["selection and not filter_main", ["selection", "filter_main"]],
    // Parentheses glued to identifiers used to be reported as "(filter_main".
    ["selection and not (filter_main or filter_optional)", ["selection", "filter_main", "filter_optional"]],
    ["(selection)", ["selection"]],
    // Any quantifier, not just "1".
    ["2 of selection*", []],
    ["all of them", []],
    // Keywords are case-insensitive.
    ["selection AND NOT filter_main", ["selection", "filter_main"]],
    // Legacy aggregation suffix is not an identifier list.
    ["selection | count() by User > 5", ["selection"]],
  ])("%s", (condition, expected) => {
    expect(conditionIdentifiers(condition)).toEqual(expected);
  });
});

describe("validateSigmaRule", () => {
  it("accepts a rule whose condition groups identifiers with parentheses", () => {
    expect(validateSigmaRule(rule("selection and not (filter_main or filter_optional)"))).toEqual({
      valid: true,
      errors: [],
    });
  });

  it("accepts a list of conditions", () => {
    const result = validateSigmaRule(rule("\n    - selection\n    - filter_main"));
    expect(result).toEqual({ valid: true, errors: [] });
  });

  it("reports identifiers missing from the detection section", () => {
    const result = validateSigmaRule(rule("selection and not missing_one"));
    expect(result.valid).toBe(false);
    expect(result.errors).toEqual([
      "Condition references undefined search identifier: missing_one",
    ]);
  });

  it.each(["just a string", "- a\n- b", "~"])(
    "reports a non-mapping document instead of throwing (%j)",
    (input) => {
      expect(validateSigmaRule(input)).toEqual({
        valid: false,
        errors: ["Rule must be a YAML mapping"],
      });
    },
  );

  it("reports YAML syntax errors", () => {
    const result = validateSigmaRule("title: a\ntitle: b\n");
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/^YAML parsing error: duplicated mapping key/);
  });
});
