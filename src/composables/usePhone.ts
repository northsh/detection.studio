import { useMediaQuery } from "@vueuse/core";

/** A phone held upright, or on its side, where the height is what runs out */
export const usePhone = () => useMediaQuery("(max-width: 639px), (max-height: 500px) and (pointer: coarse)");

/** A phone has room for one pane. The query and the lab share theirs */
export type PhonePane = "editor" | "output" | "data" | "inspector" | "problems";
