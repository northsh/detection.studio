/**
 * The emulator settings the saved state was made with. The page and the state
 * builder (lab/vm/build-state.ts) must agree on them, or the state does not restore.
 */
export const VM_MEMORY = 128 * 1024 * 1024;
export const VM_VGA_MEMORY = 2 * 1024 * 1024;
export const VM_CMDLINE = "rw root=host9p rootfstype=9p rootflags=trans=virtio,cache=loose modules=virtio_pci console=ttyS0 tsc=reliable audit=1";
/** The shell prompt set in the guest (lab/vm/rootfs/etc/profile.d/lab.sh). */
export const VM_PROMPT = "lab# ";

/** File names under the VM asset folder (public/lab/vm, built by lab/vm/build.sh). */
export const VM_FILES = {
  bios: "seabios.bin",
  vgaBios: "vgabios.bin",
  fs: "fs.json",
  rootfs: "rootfs/",
  state: "state.bin.zst",
} as const;
