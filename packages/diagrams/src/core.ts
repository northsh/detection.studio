/** The framework-free half: layout, measurement and the invariant checks. Tests import this. */
export { checkAt, checkScene } from "./check";
export { layoutFlow, railScene, rowScene, segmentsOf, STYLE } from "./layout";
export { breakParts, measure, wrapBalanced, wrapGreedy } from "./measure";
export { KINDS, SHAPES, TONES, type Shape, type Tone } from "./shapes";
export type * from "./types";
export { checkSvgScene, svgTextBox, svgTextWidth, type SvgMark, type SvgScene, type SvgText } from "./svgScene";
