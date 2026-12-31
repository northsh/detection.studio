/**
 * Runs what was picked from a menu once the menu has let go of the focus, and
 * leaves the focus where the command put it: in the search box, a file's name
 * or a dialog.
 */
import type { Command } from "@/lib/commands";

export function useMenuPick() {
  let picked = false;
  return {
    pick(command: Command) {
      picked = true;
      // Soon enough for the browser to count the click, which the clipboard and the folder picker need
      setTimeout(() => command.run());
    },
    closed(e: Event) {
      if (picked) e.preventDefault();
      picked = false;
    },
  };
}
