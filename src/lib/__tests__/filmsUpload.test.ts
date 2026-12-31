/** Which Labs films go to the store. */
import { expect, it } from "bun:test";
// @ts-expect-error a plain Node script, run without a build
import { LOG, planFilms } from "../../../scripts/films-upload.mjs";

const files = (film: string, hash: string) => [`${film}.mp4`, `${film}.webp`, `${film}-small.webp`].map((name): [string, string] => [name, hash]);
const [kept, fresh, other] = ["T1003-1-aaaaaaaa", "T1059.003-4-cccccccc", "T1105-7-dddddddd"];

it("uploads new films only, and names a stored file that holds something else", () => {
  const local = new Map([...files(kept, "ab"), ...files(fresh, "cd"), ["notes.txt", "ef"] as const]);
  expect(planFilms(new Map(files(kept, "AB")), local)).toEqual({ upload: files(fresh, "").map(([name]) => name), differ: [] });
  expect(planFilms(new Map([[`${kept}.mp4`, "00"]]), local).differ).toEqual([`${kept}.mp4`]);
  // The store has not worked out the hash: nobody can say that it is the same film
  expect(planFilms(new Map([[`${kept}.mp4`, null]]), local).differ).toEqual([`${kept}.mp4`]);
});

it("can send one film first", () => {
  const local = new Map([...files(fresh, "cd"), ...files(other, "ab")]);
  expect(planFilms(new Map(), local, fresh).upload).toEqual(files(fresh, "").map(([name]) => name));
});

it("takes the film of a run at a desktop, but no other name", () => {
  const run = "daeron-the-drunken-72f52ae3-aaaaaaaa.mp4";
  const local = new Map([
    [run, "ab"],
    ["holiday.mp4", "cd"],
  ]);
  expect(planFilms(new Map(), local).upload).toEqual([run]);
});

it("sends whole logs apart from films", () => {
  const log = "T1059.003-4-windows-server-2022-sysmon-full-0a1b2c3d.jsonl.gz";
  const local = new Map([...files(fresh, "cd"), [log, "ab"] as const]);
  expect(planFilms(new Map(), local, undefined, LOG).upload).toEqual([log]);
  expect(planFilms(new Map(), local).upload).not.toContain(log);
});
