/** Commands for the text of the open file and the rule in it, and the editor's right-click menu */
import { computed } from "vue";
import type { PrismEditor } from "prism-code-editor";
import { copySelectedLines, deleteSelectedLines, indentSelectedLines, moveSelectedLines, toggleComment } from "prism-code-editor/commands";
import { insertText, setSelection } from "prism-code-editor/utils";
import { toast } from "vue-sonner";
import { copyText, readClipboard } from "@/lib/clipboard";
import { menuItem, palette, useCommands, type Command, type MenuEntry } from "@/lib/commands";
import { attackUrl } from "@/lib/labs";
import { LEVELS } from "@/lib/ruleLevels";
import { matching, matchOf, MATCHES, techniques, testAt, toggled, topValue, withModifiers, withoutTest, withTop } from "@/lib/ruleMenu";
import { statusValues } from "@/lib/sigma/autocomplete/data";
import { useStudioMenus } from "@/composables/useStudioMenus";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

/** The changed part of a text, so an edit replaces that alone and the editor can undo it */
function difference(before: string, after: string): [start: number, end: number, put: string] {
  let start = 0;
  while (start < before.length && before[start] === after[start]) start++;
  let same = 0;
  while (same < Math.min(before.length, after.length) - start && before[before.length - 1 - same] === after[after.length - 1 - same]) same++;
  return [start, before.length - same, after.slice(start, after.length - same)];
}

/** `editor` gives the editor of the file on screen, once it is there */
export function useEditCommands(editor: () => PrismEditor | undefined) {
  const store = useWorkspaceStore();
  const { file: fileMenu, group } = useStudioMenus();
  const fs = computed(() => store.currentWorkspace.fileStore());
  const file = computed(() => fs.value.getActiveFile());

  const cursor = () => editor()?.getSelection()[0] ?? 0;
  const selected = () => {
    const e = editor();
    if (!e) return "";
    const [start, end] = e.getSelection();
    return e.value.slice(start, end);
  };
  const noFile = () => (file.value ? undefined : "No file is open.");
  const noRule = () => (file.value?.type === "sigma" || file.value?.type === "correlation" ? undefined : "Open a rule first.");
  const noSelection = () => noFile() ?? (selected() ? undefined : "Nothing is selected.");

  /** Runs on the editor with its text in focus, which the browser's undo needs */
  const on = (act: (e: PrismEditor) => unknown) => () => {
    const e = editor();
    e?.textarea?.focus({ preventScroll: true });
    if (e) act(e);
  };
  function change(next: string | null, problem = "The selection already tests this field that way.") {
    if (next === null) return void toast.error("The rule was not changed", { description: problem });
    on((e) => {
      const [start, end, put] = difference(e.value, next);
      if (next !== e.value) insertText(e, put, start, end);
    })();
  }

  const edit = (id: string, title: string, act: (e: PrismEditor) => unknown, more: Partial<Command> = {}): Command => ({
    id: `edit.${id}`,
    title,
    group: "Edit",
    // The editor and the browser answer these keys themselves
    keysElsewhere: true,
    disabled: noFile,
    run: on(act),
    ...more,
  });
  const today = () => new Date().toLocaleDateString("sv");
  const top = (key: string, value: string) => change(withTop(editor()?.value ?? "", key, value, cursor()));
  const topNow = (key: string) => topValue(editor()?.value ?? file.value?.content ?? "", key, cursor());
  const choice = (key: "level" | "status", value: string): Command => ({
    id: `rule.${key}.${value}`,
    title: `${key === "level" ? "Level" : "Status"}: ${value}`,
    group: "Rule",
    keywords: "set change severity",
    disabled: noRule,
    checked: () => !noRule() && topNow(key) === value,
    run: () => top(key, value),
  });

  useCommands([
    edit("undo", "Undo", () => document.execCommand("undo"), { shortcut: "mod+z" }),
    edit("redo", "Redo", () => document.execCommand("redo"), { shortcut: "mod+shift+z" }),
    edit(
      "cut",
      "Cut",
      async (e) => {
        const text = selected();
        await navigator.clipboard.writeText(text).then(
          () => insertText(e, ""),
          () => toast.error("Not cut", { description: "The browser did not allow it." }),
        );
      },
      { shortcut: "mod+x", disabled: noSelection },
    ),
    edit("copy", "Copy", () => copyText(selected(), "Copied"), { shortcut: "mod+c", disabled: noSelection }),
    edit(
      "paste",
      "Paste",
      async (e) => {
        const text = await readClipboard();
        if (text) insertText(e, text.replaceAll("\r\n", "\n"));
      },
      { shortcut: "mod+v" },
    ),
    edit("selectAll", "Select all", (e) => setSelection(e, 0, e.value.length), { shortcut: "mod+a" }),
    edit("find", "Find and replace", (e) => e.extensions.searchWidget?.open(), { shortcut: "mod+f", keywords: "search" }),
    {
      id: "edit.line",
      title: "Go to a line",
      group: "Edit",
      keywords: "jump number",
      shortcut: "mod+g",
      disabled: noFile,
      run: () => (palette.value = "line"),
    },
    edit("comment", "Comment or uncomment", (e) => toggleComment(e), { shortcut: "mod+/" }),
    edit("indent", "Indent", (e) => indentSelectedLines(e)),
    edit("outdent", "Outdent", (e) => indentSelectedLines(e, true)),
    edit("lineCopy", "Duplicate the line", (e) => copySelectedLines(e), { shortcut: "shift+alt+down" }),
    edit("lineUp", "Move the line up", (e) => moveSelectedLines(e, true), { shortcut: "alt+up" }),
    edit("lineDown", "Move the line down", (e) => moveSelectedLines(e), { shortcut: "alt+down" }),
    edit("lineDelete", "Delete the line", (e) => deleteSelectedLines(e), { shortcut: "mod+shift+k" }),
    ...LEVELS.map((v) => choice("level", v)),
    ...statusValues.map((v) => choice("status", v)),
    {
      id: "rule.id",
      title: "Give the rule a new ID",
      group: "Rule",
      keywords: "uuid generate",
      disabled: noRule,
      run: () => top("id", crypto.randomUUID()),
    },
    {
      id: "rule.modified",
      title: "Set the modified date to today",
      group: "Rule",
      disabled: noRule,
      run: () => top("modified", today()),
    },
    {
      id: "rule.copyId",
      title: "Copy the rule's ID",
      group: "Rule",
      disabled: () => noRule() ?? (topNow("id") ? undefined : "The rule has no ID."),
      run: () => copyText(topNow("id")!, "ID copied"),
    },
    {
      id: "rule.attack",
      title: "Open the rule's techniques on ATT&CK",
      group: "Rule",
      keywords: "mitre tags",
      disabled: () => noRule() ?? (techniques(file.value!.content).length ? undefined : "The rule has no technique tags."),
      run: () => techniques(file.value!.content).forEach((t) => window.open(attackUrl(t), "_blank", "noopener")),
    },
  ]);

  /** How the test under the cursor compares */
  function testMenu(): MenuEntry[] {
    const e = editor();
    const test = e && !noRule() ? testAt(e.value, cursor()) : null;
    if (!e || !test?.field) return [];
    const match = matchOf(test);
    const flag = (id: string, title: string, disabled?: string): MenuEntry =>
      menuItem(`test.${id}`, title, () => change(withModifiers(e.value, test, toggled(test, id))), {
        detail: id,
        checked: () => test.modifiers.includes(id),
        disabled: () => disabled,
      });
    return [
      { heading: test.field },
      ...(match === undefined
        ? []
        : MATCHES.map((m) =>
            menuItem(`test.match.${m.id || "is"}`, m.label, () => change(withModifiers(e.value, test, matching(test, m.id))), {
              checked: () => m.id === match,
            }),
          )),
      null,
      flag("all", "Match all values", match && test.values > 1 ? undefined : "Only for several values that a part of the field can match."),
      flag("cased", "Case-sensitive", match === undefined || match === "re" ? "Not for this kind of test." : undefined),
      flag("windash", "Any dash or slash", match && match !== "re" ? undefined : "Only for a part of a command line."),
      null,
      menuItem("test.remove", "Remove this test", () => change(withoutTest(e.value, test)), {
        danger: true,
        disabled: () => (test.cut ? undefined : "The only test in its selection."),
      }),
    ];
  }

  const editorMenu = (): MenuEntry[] => [
    "edit.cut",
    "edit.copy",
    "edit.paste",
    "edit.selectAll",
    null,
    ...testMenu(),
    null,
    "edit.comment",
    "edit.lineCopy",
    "edit.lineDelete",
    "edit.find",
    null,
    {
      label: "Rule",
      entries: () =>
        noRule()
          ? []
          : [
              { label: "Level", entries: () => group("rule.level.") },
              { label: "Status", entries: () => group("rule.status.") },
              "rule.id",
              "rule.modified",
              null,
              "new.filter",
              "new.pipeline",
              null,
              "rule.copyId",
              "rule.attack",
            ],
    },
    { label: "File", entries: () => (file.value ? fileMenu(file.value.id, true) : []) },
    "palette.open",
  ];

  return { editorMenu };
}
