/** IPv4 helpers for the docs' CIDR explorer. */

export function parseIp(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || +p > 255) return null;
    n = n * 256 + +p;
  }
  return n;
}

export const formatIp = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");

/** The 32 bits of an address, most significant first */
export const bits = (n: number) => Array.from({ length: 32 }, (_, i) => Math.floor(n / 2 ** (31 - i)) % 2);

export function range(base: number, prefix: number) {
  const size = 2 ** (32 - prefix);
  const first = Math.floor(base / size) * size;
  return { first, last: first + size - 1, size };
}

export const inCidr = (ip: number, base: number, prefix: number) => {
  const r = range(base, prefix);
  return ip >= r.first && ip <= r.last;
};

/** Index of the first bit where the address leaves the network, or -1 if every network bit matches */
export function firstMismatch(ip: number, base: number, prefix: number): number {
  const a = bits(ip);
  const b = bits(base);
  for (let i = 0; i < prefix; i++) if (a[i] !== b[i]) return i;
  return -1;
}
