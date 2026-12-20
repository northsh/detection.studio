# @northsh/diagrams

Path diagrams for the detection.studio docs.

```ts
import { createDiagrams } from "@northsh/diagrams";
app.use(createDiagrams({ icon: (key) => myIcons[key] }));
```

```vue
<Flow title="Rule and filter joined at conversion" :steps="[
  { label: 'rules/', kind: 'file', group: 'Git repository' },
  { label: 'filters/', kind: 'file', group: 'Git repository' },
  { label: 'sigma convert --filter filters/', kind: 'process', via: 'CI job' },
]" />
```

## Node kinds

Every step names its `kind`. Each node is the same shaded rounded box; the kind sets its
hue and its icon, no two kinds share an icon, and the key under each figure lists the kinds
it uses. A step's `icon` (a brand logo where the step names a product) hangs off the
box's bottom-right corner as a badge, so the kind stays visible. The checker counts the
overhang as part of the tile.

| Tone | Kinds |
| --- | --- |
| data | file, store, field |
| software | service, process, host |
| activity | action, event, account |
| logic | query, decision, state, concept |

Colour follows Refactoring UI: one hue per tone. A box is a light tint of its hue, shaded a
little toward the bottom, with a ring and icon in a stronger shade of the same hue. The
`accent` step takes the site's primary colour. Bands are shaded panels with no outline, so they never read as a step. Arrows have
round caps and small filled heads with rounded corners.

## Correctness checks

| Part | File | Checked by |
| --- | --- | --- |
| Text widths | `src/measure.ts`, `src/metrics.json` | Advances read from the site's DM Sans woff2 with fontkit. Chromium agrees to 0.02px |
| Line breaking | `src/measure.ts` | Property tests: every word kept, every line inside its box |
| Layout | `src/layout.ts` | `checkScene` on thousands of generated flows and on every `<Flow>` in the docs |
| Kinds | `src/shapes.ts`, `src/icons.ts` | Every kind has its own icon and name, every tone its own hue, and `checkScene` rejects a step with no kind |
| Checker | `src/check.ts` | Tests that break a correct scene and expect the checker to say how |
| Drawing | `src/Flow.vue` | Draws the scene's numbers and computes none of its own |

Every horizontal position is `p × width + o`. Each invariant is a linear inequality in the
width, so a scene that passes at both ends of its width range passes at every width
between them.

```sh
bun run --cwd packages/diagrams test      # property and checker tests
bun run --cwd packages/diagrams metrics   # after changing the font
```
