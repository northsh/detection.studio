import { describe, expect, it } from "bun:test";
import { checkPages, pageTechniques, techniqueIndex } from "../../../scripts/check-attack-ids";

const technique = (id: string, stixId: string, extra = {}) => ({
  id: stixId,
  type: "attack-pattern",
  name: `Technique ${id}`,
  external_references: [{ source_name: "mitre-attack", external_id: id }],
  ...extra,
});

const index = techniqueIndex([
  technique("T1685", "attack-pattern--new"),
  technique("T1562.001", "attack-pattern--old", { revoked: true }),
  technique("T1003", "attack-pattern--dep", { x_mitre_deprecated: true }),
  technique("T1059.001", "attack-pattern--ok"),
  { id: "r", type: "relationship", relationship_type: "revoked-by", source_ref: "attack-pattern--old", target_ref: "attack-pattern--new" },
]);

const page = `---
title: Example
attack: ["T1059.001", "T1562.001"]
---

An invented tag in prose, \`attack.t1218.099\`, is an example and not checked.

\`\`\`sigma live
tags:
  - attack.t1003
  - attack.t9999
\`\`\`
`;

describe("check-attack-ids", () => {
  it("reads IDs from frontmatter and from code blocks only", () => {
    expect(pageTechniques(page)).toEqual([
      { id: "T1059.001", line: 3 },
      { id: "T1562.001", line: 3 },
      { id: "T1003", line: 10 },
      { id: "T9999", line: 11 },
    ]);
  });

  it("flags revoked IDs with their replacement, deprecated IDs and unknown IDs", () => {
    expect(checkPages({ "a.md": page }, index)).toEqual([
      "a.md:3: T1562.001 (Technique T1562.001) was revoked, use T1685 (Technique T1685)",
      "a.md:10: T1003 (Technique T1003) is deprecated",
      "a.md:11: T9999 is not in Enterprise ATT&CK",
    ]);
  });
});
