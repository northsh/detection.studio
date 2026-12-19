/**
 * Dates on docs pages. Formatted in UTC so the prerendered HTML and the
 * hydrated page agree whatever the reader's time zone.
 */
const LONG = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const MONTH = new Intl.DateTimeFormat("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });

/** "2026-12-12T10:00:00+01:00" → "12 December 2026" */
export const longDate = (iso: string) => LONG.format(new Date(iso));

/** "2026-12-12T10:00:00Z" → "December 2026" */
export const monthLabel = (iso: string) => MONTH.format(new Date(iso));

/** "2026-12-12T10:00:00Z" → "2026-12-12", for <time datetime> */
export const isoDay = (iso: string) => new Date(iso).toISOString().slice(0, 10);

/** "2026-12-12T10:00:00Z" → "2026-12" */
export const isoMonth = (iso: string) => isoDay(iso).slice(0, 7);
