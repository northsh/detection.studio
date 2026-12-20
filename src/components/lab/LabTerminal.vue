<script lang="ts" setup>
/** The guest's root shell (its first serial port) in an xterm.js terminal. */
import { onBeforeUnmount, onMounted, ref } from "vue";
import "@xterm/xterm/css/xterm.css";
import { useLab } from "@/composables/useLab";

const lab = useLab();
const el = ref<HTMLElement>();
let dispose = () => {};

onMounted(async () => {
  const [{ Terminal }, { FitAddon }] = await Promise.all([import("@xterm/xterm"), import("@xterm/addon-fit")]);
  if (!el.value) return;
  const terminal = new Terminal({
    fontSize: 12.5,
    lineHeight: 1.15,
    scrollback: 5000,
    convertEol: true,
    cursorBlink: true,
    theme: { background: "#0b0d10", foreground: "#d6dae0" },
  });
  const fit = new FitAddon();
  terminal.loadAddon(fit);
  terminal.open(el.value);
  const refit = () => el.value?.offsetWidth && fit.fit();
  refit();
  const observer = new ResizeObserver(refit);
  observer.observe(el.value);
  const type = lab.attachTerminal((bytes) => terminal.write(bytes));
  terminal.onData(type);
  dispose = () => {
    observer.disconnect();
    lab.attachTerminal(() => {});
    terminal.dispose();
  };
});

onBeforeUnmount(() => dispose());
</script>

<template>
  <div class="flex h-full min-h-0 flex-col bg-[#0b0d10]">
    <div class="flex h-7 shrink-0 items-center gap-2 border-b border-white/10 px-2.5 text-xs text-white/50">
      <span class="font-medium text-white/80">root@lab</span>
      <span>Alpine 3.21, 32-bit, ttyS0</span>
      <span class="ml-auto hidden sm:inline">Type here to run your own commands</span>
    </div>
    <div ref="el" class="min-h-0 flex-1 px-2 pt-1" data-test-id="lab-terminal"></div>
  </div>
</template>
