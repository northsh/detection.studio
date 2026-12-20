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

Every step names its `kind`, and each kind has one outline (`src/shapes.ts`), following
flowchart, C4 and D2 conventions: a page for a file, a rounded box for a service, a
cylinder for a store, a diamond for a decision, a parallelogram for an event. Two kinds
never share an outline, and the key under each figure lists the kinds it uses. Bands are
dashed boundaries, as in C4. `icon` takes brand logos only.

| Kind | Outline | Kind | Outline |
| --- | --- | --- | --- |
| file | page, folded corner | query | trapezoid |
| service | rounded box | decision | diamond |
| process | box with side bars | state | circle |
| store | cylinder | account | person |
| action | chevron | concept | hexagon |
| event | parallelogram | host | monitor |
| field | split bar | | |

## Correctness checks

| Part | File | Checked by |
| --- | --- | --- |
| Text widths | `src/measure.ts`, `src/metrics.json` | Advances read from the site's DM Sans woff2 with fontkit. Chromium agrees to 0.02px |
| Line breaking | `src/measure.ts` | Property tests: every word kept, every line inside its box |
| Layout | `src/layout.ts` | `checkScene` on thousands of generated flows and on every `<Flow>` in the docs |
| Shapes | `src/shapes.ts` | Every kind has a distinct outline and name inside the 40px tile, and `checkScene` rejects a step with no kind |
| Checker | `src/check.ts` | Tests that break a correct scene and expect the checker to say how |
| Drawing | `src/Flow.vue` | Draws the scene's numbers and computes none of its own |

Every horizontal position is `p × width + o`. Each invariant is a linear inequality in the
width, so a scene that passes at both ends of its width range passes at every width
between them.

```sh
bun run --cwd packages/diagrams test      # property and checker tests
bun run --cwd packages/diagrams metrics   # after changing the font
```
