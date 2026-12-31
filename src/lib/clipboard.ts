import { toast } from "vue-sonner";

/** Puts text on the clipboard and says so */
export async function copyText(text: string, done: string) {
  try {
    await navigator.clipboard.writeText(text);
    toast.success(done);
  } catch {
    toast.error("Not copied", { description: "The browser did not allow it." });
  }
}

/** The clipboard's text, or undefined when the browser or the reader says no */
export async function readClipboard(): Promise<string | undefined> {
  try {
    return await navigator.clipboard.readText();
  } catch {
    toast.error("The browser did not share the clipboard", { description: "Allow it for this site, or paste with the keyboard." });
  }
}
