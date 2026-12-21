/**
 * The lab guest: a v86 machine whose first serial port is the root shell and
 * whose second carries syslog. Used by the page and by the headless runner.
 */
import type { V86 } from "v86";
import { Ingest, type LabEvent } from "./ingest";
import { LineBuffer } from "./syslog";
import type { Guest } from "./scenario";
import { VM_CMDLINE, VM_FILES, VM_MEMORY, VM_PROMPT, VM_VGA_MEMORY } from "./vmConfig";

export interface VmAssets {
  /** The v86 constructor (the page and Node load it differently). */
  V86: typeof V86;
  /** URL or path of v86.wasm. */
  wasm: string;
  /** URL or path of the VM asset folder, ending in a slash. */
  base: string;
  /** Restore the saved state instead of booting (about a second instead of a minute). */
  restore?: boolean;
  /** The id of the first event, so a new guest continues where the last one stopped. */
  firstEventId?: number;
  /** Changes with each build of the guest. Added to the state and file index URLs, so a cache cannot pair an old saved state with a newer page. */
  rev?: string;
}

export function vmOptions(assets: VmAssets) {
  const rev = assets.rev ? `?v=${assets.rev}` : "";
  return {
    wasm_path: assets.wasm,
    bios: { url: assets.base + VM_FILES.bios + rev },
    vga_bios: { url: assets.base + VM_FILES.vgaBios + rev },
    autostart: true,
    memory_size: VM_MEMORY,
    vga_memory_size: VM_VGA_MEMORY,
    bzimage_initrd_from_filesystem: true,
    cmdline: VM_CMDLINE,
    filesystem: { baseurl: assets.base + VM_FILES.rootfs, basefs: assets.base + VM_FILES.fs + rev },
    uart1: true,
    // A virtio NIC whose HTTP requests the emulator answers with fetch(). The
    // guest leaves eth0 down unless its VM file asks for the network.
    net_device: { type: "virtio" as const, relay_url: "fetch" },
    disable_keyboard: true,
    disable_mouse: true,
    disable_speaker: true,
    ...(assets.restore ? { initial_state: { url: assets.base + VM_FILES.state + rev } } : {}),
  };
}

/** How much of a command's output is kept for the runner to read. */
const OUTPUT_LIMIT = 64_000;

type Waiter = { predicate: (events: LabEvent[]) => boolean; resolve: () => void };

export class LabVm implements Guest {
  readonly emulator: V86;
  private ingest: Ingest;
  private muted = false;
  private log: LabEvent[] = [];
  private waiters: Waiter[] = [];
  private tail = "";
  /** What the shell printed since the running command was typed. */
  private output = "";
  private promptWaiters: (() => void)[] = [];
  private queue: Promise<void> = Promise.resolve();
  private encoder = new TextEncoder();

  /** Called with each byte the root shell prints. */
  onTerminal: (byte: number) => void = () => {};
  /** Called with the events parsed from each syslog line. */
  onEvents: (events: LabEvent[]) => void = () => {};

  constructor(assets: VmAssets) {
    this.ingest = new Ingest(assets.firstEventId);
    this.emulator = new assets.V86(vmOptions(assets));
    const lines = new LineBuffer((line) => this.receive(this.ingest.line(line)));
    this.emulator.add_listener("serial1-output-byte", (byte: number) => lines.push(byte));
    this.emulator.add_listener("serial0-output-byte", (byte: number) => {
      if (!this.muted) this.onTerminal(byte);
      if (this.output.length < OUTPUT_LIMIT) this.output += String.fromCharCode(byte);
      this.tail = (this.tail + String.fromCharCode(byte)).slice(-VM_PROMPT.length);
      if (this.tail !== VM_PROMPT) return;
      // A hidden command's echo, output and closing prompt stay off the terminal, which still shows the prompt before it
      this.muted = false;
      for (const resolve of this.promptWaiters.splice(0)) resolve();
    });
  }

  private receive(events: LabEvent[]) {
    if (!events.length) return;
    this.log.push(...events);
    this.onEvents(events);
    this.waiters = this.waiters.filter((w) => {
      if (!w.predicate(this.log)) return true;
      w.resolve();
      return false;
    });
  }

  /** Resolves at the next shell prompt. */
  prompt(): Promise<void> {
    return new Promise((resolve) => this.promptWaiters.push(resolve));
  }

  /** Send keystrokes to the root shell. */
  type(text: string) {
    this.emulator.serial_send_bytes(0, this.encoder.encode(text));
  }

  /** Type a command and wait for the prompt; resolves with what the shell printed. Commands queue behind one another. `hidden` keeps it off the terminal. */
  run(command: string, hidden = false): Promise<string> {
    const next = this.queue.then(async () => {
      const done = this.prompt();
      this.muted = hidden;
      this.output = "";
      this.type(command + "\n");
      await done;
      return this.output;
    });
    this.queue = next.then(
      () => {},
      () => {},
    );
    return next;
  }

  /** Write a file into the guest's root file system (over 9p, without typing it). */
  async writeFile(path: string, content: string): Promise<void> {
    await this.emulator.create_file(path, this.encoder.encode(content));
  }

  /** The id of the newest event, or of the one before the first. */
  get lastEventId(): number {
    return this.log.at(-1)?.id ?? this.ingest.nextId - 1;
  }

  events(): LabEvent[] {
    return this.log;
  }

  waitFor(predicate: (events: LabEvent[]) => boolean, ms: number): Promise<void> {
    if (predicate(this.log)) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== waiter);
        reject(new Error(`The guest logged nothing matching within ${ms / 1000} s`));
      }, ms);
      const waiter: Waiter = {
        predicate,
        resolve: () => {
          clearTimeout(timer);
          resolve();
        },
      };
      this.waiters.push(waiter);
    });
  }

  /** Forget the events received so far (the guest keeps running). */
  clear() {
    this.log = [];
  }

  destroy() {
    void this.emulator.destroy();
  }
}
