// Refresh public risk lists into risk_domains / risk_networks. Schedule it: daily (Tor exits: hourly).
// The lists are untrusted downloads: every line is validated, a source that looks wrong (too small,
// too big, too many bad lines, HTTP error) is skipped and its previous rows are kept.
import { isIP } from "node:net";
import type { Query } from "./store.ts";

export interface ListSource {
  name: string; // stored as `source`; also the attribution
  url: string;
  target: "domain" | "tor" | "vpn" | "datacenter";
  minEntries: number; // fewer valid entries than this ⇒ skip (truncated/garbled download)
  maxBytes: number;
}

// Licenses (checked 2026-11-30): disposable/* MIT; disposable-email-domains/* CC0;
// X4BNet lists MIT, built from IPLocate data (CC BY-SA 4.0, attribution); Tor Project list is public.
export const DEFAULT_SOURCES: ListSource[] = [
  {
    name: "disposable/disposable-email-domains",
    // NOT the "strict" variants: those add legitimate providers on purpose (outlook.com, proton.me...)
    url: "https://raw.githubusercontent.com/disposable/disposable-email-domains/master/domains_mx.txt",
    target: "domain",
    minEntries: 10_000,
    maxBytes: 20_000_000,
  },
  {
    name: "disposable-email-domains/disposable-email-domains",
    url: "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf",
    target: "domain",
    minEntries: 1_000,
    maxBytes: 5_000_000,
  },
  {
    name: "torproject/torbulkexitlist",
    url: "https://check.torproject.org/torbulkexitlist",
    target: "tor",
    minEntries: 300,
    maxBytes: 2_000_000,
  },
  {
    name: "X4BNet/lists_vpn:vpn-ipv4",
    url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
    target: "vpn",
    minEntries: 1_000,
    maxBytes: 10_000_000,
  },
  {
    name: "X4BNet/lists_vpn:datacenter-ipv4",
    url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
    target: "datacenter",
    minEntries: 5_000,
    maxBytes: 20_000_000,
  },
  {
    name: "X4BNet/lists_vpn:datacenter-ipv6",
    url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt",
    target: "datacenter",
    minEntries: 1_000,
    maxBytes: 10_000_000,
  },
];

const DOMAIN = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/** One valid entry per line, or null. Networks come back as "ip" or "ip/prefix". */
export function parseEntry(line: string, target: ListSource["target"]): string | null {
  const s = line.trim().toLowerCase();
  if (target === "domain") return DOMAIN.test(s) ? s : null;
  const [ip, prefix, extra] = s.split("/");
  const family = isIP(ip ?? "");
  if (!family || extra !== undefined) return null;
  if (prefix === undefined) return ip;
  const bits = Number(prefix);
  const max = family === 4 ? 32 : 128;
  // shortcut: a list-wide /0../7 would flag a huge slice of the internet; treat it as garbage
  return /^\d{1,3}$/.test(prefix) && bits >= 8 && bits <= max ? `${ip}/${bits}` : null;
}

export function parseList(text: string, target: ListSource["target"]) {
  const entries = new Set<string>();
  let invalid = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const e = parseEntry(line, target);
    if (e) entries.add(e);
    else invalid++;
  }
  return { entries: [...entries], invalid };
}

export interface RefreshResult {
  source: string;
  status: "loaded" | "skipped";
  entries: number;
  invalid: number;
  reason?: string;
}

/** Downloads and replaces each source's rows in one statement. Never throws for a single bad source. */
export async function refreshLists(
  query: Query,
  { sources = DEFAULT_SOURCES, fetchFn = fetch }: { sources?: ListSource[]; fetchFn?: typeof fetch } = {},
): Promise<RefreshResult[]> {
  const out: RefreshResult[] = [];
  for (const src of sources) {
    const skip = (reason: string, entries = 0, invalid = 0) =>
      out.push({ source: src.name, status: "skipped", entries, invalid, reason });
    try {
      if (!src.url.startsWith("https://")) {
        skip("url must be https");
        continue;
      }
      const res = await fetchFn(src.url, { signal: AbortSignal.timeout(30_000), redirect: "follow" });
      if (!res.ok) {
        skip(`http ${res.status}`);
        continue;
      }
      const text = await res.text();
      if (text.length > src.maxBytes) {
        skip(`larger than ${src.maxBytes} bytes`);
        continue;
      }
      const { entries, invalid } = parseList(text, src.target);
      if (entries.length < src.minEntries) {
        skip(`only ${entries.length} valid entries (min ${src.minEntries})`, entries.length, invalid);
        continue;
      }
      if (invalid > entries.length * 0.01) {
        skip(`${invalid} invalid lines`, entries.length, invalid);
        continue;
      }
      await replaceRows(query, src, entries);
      out.push({ source: src.name, status: "loaded", entries: entries.length, invalid });
    } catch (e) {
      skip(e instanceof Error ? e.message : String(e));
    }
  }
  return out;
}

// Rows of this source not in the new list are deleted, new ones inserted, kept ones touched.
// Delete and insert act on disjoint rows, so one statement replaces the set atomically.
async function replaceRows(query: Query, src: ListSource, entries: string[]) {
  if (src.target === "domain") {
    await query(
      `with incoming as (select distinct unnest($2::text[]) as domain),
       del as (delete from risk_domains d where d.source = $1
               and not exists (select 1 from incoming i where i.domain = d.domain)),
       ins as (insert into risk_domains (domain, source) select domain, $1 from incoming
               on conflict (domain, source) do update set updated_at = now())
       select 1`,
      [src.name, entries],
    );
    return;
  }
  await query(
    `with incoming as (select distinct unnest($2::cidr[]) as network),
     del as (delete from risk_networks n where n.source = $1 and n.kind = $3
             and not exists (select 1 from incoming i where i.network = n.network)),
     ins as (insert into risk_networks (network, kind, source) select network, $3, $1 from incoming
             on conflict (network, kind, source) do update set updated_at = now())
     select 1`,
    [src.name, entries, src.target],
  );
}
