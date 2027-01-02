/** Lays out a Sankey diagram: nodes in columns, each link as wide as its count at both ends. */

export interface SankeyNode {
  id: string;
  name: string;
  /** Used where the full name has no room */
  short?: string;
  column: number;
  tone: "sigma" | "labs" | "both" | "fixed" | "plain" | "quiet";
}

/** [from, to, count] */
export type SankeyLink = [string, string, number];

export interface Box extends SankeyNode {
  x: number;
  y: number;
  height: number;
  value: number;
}

export interface Ribbon {
  from: Box;
  to: Box;
  value: number;
  path: string;
}

export interface SankeyLayout {
  width: number;
  height: number;
  boxes: Box[];
  ribbons: Ribbon[];
}

export const NODE_WIDTH = 10;
/** Room for a label on two lines beside a node of any height */
const ROW = 36;

export function layoutSankey(nodes: SankeyNode[], links: SankeyLink[], size: { width: number; height: number; labels: number }): SankeyLayout {
  const live = links.filter(([, , n]) => n > 0);
  const sum = (id: string, end: 0 | 1) => live.reduce((total, l) => (l[end] === id ? total + l[2] : total), 0);
  const used = nodes.map((n) => ({ ...n, value: Math.max(sum(n.id, 0), sum(n.id, 1)) })).filter((n) => n.value > 0);
  const columns = [...new Set(used.map((n) => n.column))].sort((a, b) => a - b);
  const most = Math.max(...columns.map((c) => used.filter((n) => n.column === c).length));
  const largest = Math.max(...columns.map((c) => used.filter((n) => n.column === c).reduce((t, n) => t + n.value, 0)));
  // A thin node still takes a row, so the scale leaves that room in the fullest column
  const scale = Math.max(size.height - (most - 1) * ROW, size.height / 3) / largest;
  const step = columns.length > 1 ? (size.width - size.labels - NODE_WIDTH) / (columns.length - 1) : 0;

  const boxes: Box[] = [];
  let bottom = 0;
  columns.forEach((column, i) => {
    let y = 0;
    for (const node of used.filter((n) => n.column === column)) {
      const height = Math.max(node.value * scale, 1.5);
      boxes.push({ ...node, x: i * step, y, height });
      bottom = Math.max(bottom, y + Math.max(height, ROW - 8));
      y += Math.max(height + 16, ROW);
    }
  });

  const at = new Map(boxes.map((b) => [b.id, b]));
  const order = (id: string) => boxes.findIndex((b) => b.id === id);
  const out = new Map<string, number>();
  const into = new Map<string, number>();
  const ribbons = live
    .filter(([a, b]) => at.has(a) && at.has(b))
    .sort((a, b) => order(a[0]) - order(b[0]) || order(a[1]) - order(b[1]))
    .map(([a, b, value]) => {
      const from = at.get(a)!;
      const to = at.get(b)!;
      const thick = value * scale;
      const y0 = from.y + (out.get(a) ?? 0);
      const y1 = to.y + (into.get(b) ?? 0);
      out.set(a, (out.get(a) ?? 0) + thick);
      into.set(b, (into.get(b) ?? 0) + thick);
      const x0 = from.x + NODE_WIDTH;
      const x1 = to.x;
      const mid = (x0 + x1) / 2;
      const f = (n: number) => +n.toFixed(2);
      const path = `M${f(x0)} ${f(y0)}C${f(mid)} ${f(y0)} ${f(mid)} ${f(y1)} ${f(x1)} ${f(y1)}V${f(y1 + thick)}C${f(mid)} ${f(y1 + thick)} ${f(mid)} ${f(y0 + thick)} ${f(x0)} ${f(y0 + thick)}Z`;
      return { from, to, value, path };
    });
  return { width: size.width, height: bottom, boxes, ribbons };
}
