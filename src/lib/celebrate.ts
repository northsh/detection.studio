/**
 * A solved exercise: green light bursts from the block and permeates the page.
 * A wave front washes out to the far corner with coloured ribbons and turning
 * rings, and leaves motes that drift upward. Drawn on a canvas over the page,
 * one at a time. `.solved-burst` in docs.css places it.
 */
const DURATION = 1400;
/** Green leads, then round through cyan, blue, violet, pink and gold */
const HUES = [155, 195, 250, 295, 350, 85];
const TAU = Math.PI * 2;

const clamp = (n: number, min = 0, max = 1) => Math.min(max, Math.max(min, n));
const easeOut = (n: number) => 1 - (1 - n) ** 3;

export function celebrate(source: Element): void {
  if (document.querySelector(".solved-burst")) return;
  const canvas = document.createElement("canvas");
  canvas.className = "solved-burst";
  canvas.setAttribute("aria-hidden", "true");
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const width = window.innerWidth;
  const height = window.innerHeight;
  const scale = Math.min(window.devicePixelRatio || 1, 1.5);
  canvas.width = width * scale;
  canvas.height = height * scale;
  ctx.scale(scale, scale);
  document.body.append(canvas);

  // The middle of the part of the block that is on screen
  const box = source.getBoundingClientRect();
  const x = (clamp(box.left, 0, width) + clamp(box.right, 0, width)) / 2;
  const y = (clamp(box.top, 0, height) + clamp(box.bottom, 0, height)) / 2;
  const reach = Math.hypot(Math.max(x, width - x), Math.max(y, height - y));

  // Light adds up on a dark page. On a light one it would vanish into the white, so paint it
  const dark = document.documentElement.classList.contains("dark");
  const ink = (lightness: number, alpha: number, hue = 165) => `oklch(${dark ? lightness : lightness - 0.24} 0.17 ${hue} / ${clamp(alpha)})`;
  const hueAt = (i: number) => HUES[i % HUES.length];
  const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const motes = Array.from({ length: Math.round(clamp((width * height) / 7000, 60, 190)) }, () => {
    const px = Math.random() * width;
    const py = Math.random() * height;
    return {
      x: px,
      y: py,
      hue: HUES[Math.floor(Math.random() * HUES.length)],
      size: 1 + Math.random() ** 2 * 3.5,
      rise: 20 + Math.random() * 70,
      phase: Math.random() * TAU,
      far: Math.hypot(px - x, py - y) / reach,
    };
  });

  function circle(radius: number, from = 0, to = TAU) {
    ctx!.beginPath();
    ctx!.arc(x, y, radius, from, to);
    ctx!.stroke();
  }

  function draw(elapsed: number) {
    const t = clamp(elapsed / DURATION);
    const fade = clamp(t / 0.06) * clamp((1 - t) / 0.35);
    ctx!.clearRect(0, 0, width, height);
    ctx!.globalCompositeOperation = dark ? "lighter" : "source-over";

    // The whole page takes on the light for a moment
    ctx!.fillStyle = ink(0.7, 0.13 * Math.sin(Math.PI * clamp(t * 1.25)));
    ctx!.fillRect(0, 0, width, height);
    if (still) return;

    // The wave front, bright at its edge with a long wake behind it
    const spread = easeOut(clamp(t / 0.6));
    const front = spread * reach * 1.15;
    if (front > 1) {
      const wave = ctx!.createRadialGradient(x, y, 0, x, y, front * 1.08);
      wave.addColorStop(0, ink(0.8, 0));
      wave.addColorStop(0.55, ink(0.75, 0.07 * fade));
      wave.addColorStop(0.9, ink(0.86, 0.5 * fade * (1 - spread * 0.5)));
      wave.addColorStop(1, ink(0.9, 0));
      ctx!.fillStyle = wave;
      ctx!.fillRect(0, 0, width, height);
    }

    // Ribbons that curl out from the source, tapered at both ends and shading into
    // the next colour, each with a thread twisting round it
    const arms = 9;
    const grown = easeOut(clamp(t / 0.7));
    const tail = easeOut(clamp((t - 0.2) / 0.75));
    ctx!.lineCap = "round";
    for (let arm = 0; arm < arms; arm++) {
      const start = (arm / arms) * TAU + t * 1.4;
      const turn = arm % 2 ? 1 : -1;
      const length = reach * (0.55 + 0.4 * ((arm * 7) % arms) * (1 / arms));
      const spine = Array.from({ length: 49 }, (_, step) => {
        const s = tail + (grown - tail) * (step / 48);
        // The angle winds faster towards the tip, which curls it into a hook
        const angle = start + turn * (s * 1.6 + s ** 4 * 3.2) + Math.sin(s * 14 - t * 12) * 0.05;
        const radius = s * length - s ** 5 * length * 0.22;
        return { x: x + Math.cos(angle) * radius, y: y + Math.sin(angle) * radius };
      });
      // The spine pushed sideways by `by(u)`, u running from tail to tip
      const beside = (by: (u: number) => number) =>
        spine.map((p, i) => {
          const before = spine[Math.max(i - 1, 0)];
          const after = spine[Math.min(i + 1, spine.length - 1)];
          const dx = after.x - before.x;
          const dy = after.y - before.y;
          const off = by(i / (spine.length - 1)) / (Math.hypot(dx, dy) || 1);
          return { x: p.x - dy * off, y: p.y + dx * off };
        });
      const half = (u: number) => Math.sin(Math.PI * u ** 1.6) * (5 + (arm % 3) * 2);
      const shade = ctx!.createLinearGradient(spine[0].x, spine[0].y, spine[48].x, spine[48].y);
      shade.addColorStop(0, ink(0.78, 0.15 * fade, hueAt(arm)));
      shade.addColorStop(1, ink(0.85, 0.85 * fade, hueAt(arm + 1)));
      ctx!.fillStyle = shade;
      ctx!.beginPath();
      for (const p of beside(half)) ctx!.lineTo(p.x, p.y);
      for (const p of beside((u) => -half(u)).reverse()) ctx!.lineTo(p.x, p.y);
      ctx!.fill();

      ctx!.strokeStyle = ink(0.93, 0.8 * fade, hueAt(arm + 2));
      ctx!.lineWidth = 1.25;
      ctx!.beginPath();
      for (const p of beside((u) => Math.sin(u * TAU * 3 - t * 18) * (6 + half(u)) * Math.sin(Math.PI * u))) ctx!.lineTo(p.x, p.y);
      ctx!.stroke();
    }

    // Rings of broken arcs and ticks, turning against each other
    for (let ring = 0; ring < 3; ring++) {
      const grow = easeOut(clamp((t - ring * 0.07) / 0.55));
      if (!grow) continue;
      const radius = grow * (70 + ring * 75);
      const spin = t * (ring % 2 ? -3.5 : 3);
      const alpha = fade * (1 - ring * 0.2);
      ctx!.lineWidth = 1.5;
      for (let part = 0; part < 3 + ring; part++) {
        const from = spin + (part / (3 + ring)) * TAU;
        ctx!.strokeStyle = ink(0.88, 0.85 * alpha, hueAt(ring * 2 + part));
        circle(radius, from, from + (TAU / (3 + ring)) * 0.72);
      }
      ctx!.strokeStyle = ink(0.85, 0.7 * alpha, hueAt(ring));
      ctx!.lineWidth = 7;
      ctx!.setLineDash([2, 11]);
      ctx!.lineDashOffset = spin * 20;
      circle(Math.max(0, radius - 10));
      ctx!.setLineDash([]);
    }

    // Motes light up as the wave passes them, then float away
    for (const mote of motes) {
      const age = (front / reach - mote.far) * 1.2;
      if (age <= 0) continue;
      const twinkle = 0.65 + 0.35 * Math.sin(mote.phase + t * 16);
      const alpha = clamp(age * 5) * fade * twinkle;
      const px = mote.x + Math.sin(mote.phase + t * 5) * 10;
      const py = mote.y - mote.rise * t * t * 2;
      for (const [size, strength] of [
        [mote.size * 3.5, 0.14],
        [mote.size, 0.9],
      ]) {
        ctx!.fillStyle = ink(0.9, alpha * strength, mote.hue);
        ctx!.beginPath();
        ctx!.arc(px, py, size, 0, TAU);
        ctx!.fill();
      }
    }
  }

  let started = 0;
  function frame(now: number) {
    started ||= now;
    draw(now - started);
    if (now - started < DURATION) requestAnimationFrame(frame);
    else canvas.remove();
  }
  requestAnimationFrame(frame);
}
