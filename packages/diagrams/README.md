# @northsh/diagrams

Path diagrams for the detection.studio docs.

```ts
import { createDiagrams } from "@northsh/diagrams";
app.use(createDiagrams({ icon: (key) => myIcons[key] }));
```

```vue
<Flow title="Rule and filter joined at conversion" :steps="[
  { label: 'rules/', group: 'Git repository' },
  { label: 'filters/', group: 'Git repository' },
  { label: 'sigma convert --filter filters/', via: 'CI job' },
]" />
```

## Correctness checks

| Part | File | Checked by |
| --- | --- | --- |
| Text widths | `src/measure.ts`, `src/metrics.json` | Advances read from the site's DM Sans woff2 with fontkit. Chromium agrees to 0.02px |
| Line breaking | `src/measure.ts` | Property tests: every word kept, every line inside its box |
| Layout | `src/layout.ts` | `checkScene` on thousands of generated flows and on every `<Flow>` in the docs |
| Checker | `src/check.ts` | Tests that break a correct scene and expect the checker to say how |
| Drawing | `src/Flow.vue` | Draws the scene's numbers and computes none of its own |

Every horizontal position is `p × width + o`. Each invariant is a linear inequality in the
width, so a scene that passes at both ends of its width range passes at every width
between them.

```sh
bun run --cwd packages/diagrams test      # property and checker tests
bun run --cwd packages/diagrams metrics   # after changing the font
```
