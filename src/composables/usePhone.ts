import { useMediaQuery } from "@vueuse/core";

/** A phone held upright, or on its side, where the height is what runs out */
export const usePhone = () => useMediaQuery("(max-width: 639px), (max-height: 500px) and (pointer: coarse)");

/** What a phone shows at a time: the rule with its query, or one other pane. The lab is there while a test or VM file is open */
export type PhonePane = "rule" | "lab" | "data" | "inspector" | "problems";
