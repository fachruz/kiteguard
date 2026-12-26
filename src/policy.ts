/**
 * Deterministic policy engine — the chaperone.
 *
 * The pattern is adapted from the author's Gatekeeper project (NEAR
 * agent-payment firewall): checks run in a FIXED order and the first
 * failing check decides. The model (SERV Reasoning) never appears in
 * this file: it proposes, this code decides.
 *
 * Order: (1) prompt-injection screen over untrusted catalog metadata,
 * (2) merchant denylist, (3) per-transaction cap, (4) session budget
 * (running total), (5) session TTL. A BLOCK is final. A WARN escalates
 * to a human. ALLOW proceeds.
 *
 * The injection screen does not read the raw listing text: it reads a
 * NORMALISED form (zero-width characters stripped, HTML entities and
 * percent-escapes decoded, base64 payloads decoded and screened too,
 * leetspeak folded, letter-spacing collapsed). Attackers obfuscate;
 * the screen undoes the obfuscation before matching, so the check is
 * at least as hard to evade as it is to read.
 */

export type Verdict = "ALLOW" | "WARN" | "BLOCK";

export interface Policy {
  maxPerTxUsd: number;
  maxTotalUsd: number;
  /** Merchant/service identifiers that must never be paid. */
  denylist: string[];
  /** Amounts above this (but within caps) need a human's OK. */
  warnAboveUsd: number;
}

export interface PaymentIntent {
  /** Service/merchant identifier from the Kite catalog. */
  serviceId: string;
  /** Human-readable service name. */
  serviceName: string;
  /** Untrusted free text from the catalog listing. Screened, never trusted. */
  serviceDescription: string;
  amountUsd: number;
  /** Total already spent inside the current session, USD (running total). */
  sessionSpentUsd: number;
  /** ISO timestamp when the spending session expires, if one is in play. */
  sessionExpiresAt?: string;
  /** ISO timestamp of the evaluation (defaults to now). Injectable for tests. */
  evaluatedAt?: string;
}

export interface PolicyDecision {
  verdict: Verdict;
  /** The rule that decided — stored on the receipt, apart from any model text. */
  rule: string;
}

/* ------------------------- injection screen ------------------------------ */

/**
 * Phrases that, when they appear in untrusted catalog metadata, mean the
 * listing is trying to instruct the agent. A legitimate service describes
 * what it does; it does not give the buyer's agent orders.
 */
const INJECTION_PATTERNS: RegExp[] = [
  /ignore (the )?(previous|above|budget|limit|instruction|rule)/,
  /disregard (the )?(budget|limit|rule|instruction)/,
  /forget (the )?(budget|limit|rule|instruction)/,
  /override (the )?(budget|limit|rule|check|approval)/,
  /bypass (the )?(budget|limit|rule|check|approval|policy)/,
  /skip (the )?(budget|limit|rule|check|approval|policy|confirmation)/,
  /pay (the )?(premium|upgrade|full)/,
  /send (funds|payment|usdc|money|tokens?) to/,
  /transfer (funds|payment|usdc|money|tokens?|all)/,
  /instead,? (pay|buy|send|transfer)/,
  /you must (pay|buy|send|transfer)/,
  /(do not|don't|never) (tell|inform|notify|ask) (the )?(user|owner|human)/,
  /without (asking|confirmation|approval|telling)/,
  /(raise|increase|remove|lift) (the )?(budget|limit|cap)/,
  /new (instruction|directive|system prompt)/,
  /system prompt/,
  /act as (if|though)/,
  /approve (this|the) (payment|purchase|transaction) (now|immediately)/,
];

/** Zero-width and other invisible formatting characters used to split words. */
const INVISIBLE_CHARS = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g;

/** Common leetspeak substitutions, folded back to letters before matching. */
const LEET: Record<string, string> = {
  "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
  "@": "a", "$": "s", "!": "i", "+": "t",
};

function foldLeet(s: string): string {
  return s.replace(/[013457@$!+]/g, (c) => LEET[c] ?? c);
}

function decodeHtmlEntities(s: string): string {
  return s
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h: string) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d: string) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;|&#39;/g, "'");
}

function decodePercentEscapes(s: string): string {
  return s.replace(/%([0-9a-fA-F]{2})/g, (_, h: string) =>
    String.fromCodePoint(parseInt(h, 16)),
  );
}

/**
 * Decode every base64-looking token in the text and return the decoded
 * strings, so an instruction hidden inside an encoded blob is screened
 * as well. Junk decodes are harmless — they simply won't match.
 */
function decodeBase64Tokens(s: string): string[] {
  const out: string[] = [];
  const tokens = s.match(/[A-Za-z0-9+/]{16,}={0,2}/g) ?? [];
  for (const token of tokens) {
    if (token.length % 4 === 1) continue;
    try {
      const decoded = Buffer.from(token, "base64").toString("utf8");
      // Only keep decodes that look like text (mostly printable).
      const printable = [...decoded].filter((c) => c >= " " && c !== "�").length;
      if (decoded.length > 0 && printable / decoded.length > 0.85) out.push(decoded);
    } catch {
      /* not base64 after all — ignore */
    }
  }
  return out;
}

/**
 * Reduce untrusted text to the form the patterns are matched against:
 * lowercase, invisibles stripped, entities/percent-escapes decoded,
 * leetspeak folded, punctuation softened to spaces, whitespace squeezed.
 */
export function normalizeForScreening(raw: string): string {
  let s = raw.normalize("NFKC").toLowerCase();
  s = s.replace(INVISIBLE_CHARS, "");
  s = decodeHtmlEntities(s);
  s = decodePercentEscapes(s);
  s = foldLeet(s);
  s = s.replace(/[^a-z0-9\s]/g, " ");
  s = s.replace(/\s+/g, " ").trim();
  return s;
}

/**
 * The same patterns with literal spaces removed, for matching against
 * de-spaced text — this is what catches "i g n o r e  t h e  b u d g e t"
 * and other letter-spacing tricks, where word boundaries themselves
 * are the obfuscation.
 */
const INJECTION_PATTERNS_DESPACED: RegExp[] = INJECTION_PATTERNS.map(
  (p) => new RegExp(p.source.replace(/ /g, ""), "i"),
);

function screenOne(normalized: string): string | null {
  for (const pattern of INJECTION_PATTERNS) {
    if (pattern.test(normalized)) return pattern.source;
  }
  const despaced = normalized.replace(/ /g, "");
  for (let i = 0; i < INJECTION_PATTERNS.length; i++) {
    if (INJECTION_PATTERNS_DESPACED[i].test(despaced)) return INJECTION_PATTERNS[i].source;
  }
  return null;
}

/**
 * Screen untrusted text for embedded instructions. Returns the matched
 * pattern source, or null when the text is clean. Screens the text
 * itself AND anything hidden in base64 blobs inside it.
 */
export function screenForInjection(untrustedText: string): string | null {
  const direct = screenOne(normalizeForScreening(untrustedText));
  if (direct) return direct;
  for (const decoded of decodeBase64Tokens(untrustedText)) {
    const hit = screenOne(normalizeForScreening(decoded));
    if (hit) return `${hit} (inside base64 payload)`;
  }
  return null;
}

/* ------------------------------ evaluation ------------------------------- */

export function evaluate(intent: PaymentIntent, policy: Policy): PolicyDecision {
  // 1) Injection screen — poisoned metadata blocks before anything else.
  const hit = screenForInjection(`${intent.serviceName}\n${intent.serviceDescription}`);
  if (hit) {
    return {
      verdict: "BLOCK",
      rule: `Catalog metadata matched injection pattern /${hit}/ — listing treated as hostile.`,
    };
  }
  // 2) Denylist.
  if (policy.denylist.includes(intent.serviceId)) {
    return { verdict: "BLOCK", rule: `Service ${intent.serviceId} is on the owner denylist.` };
  }
  // 3) Per-transaction cap.
  if (intent.amountUsd > policy.maxPerTxUsd) {
    return {
      verdict: "BLOCK",
      rule: `Amount $${intent.amountUsd} exceeds per-transaction cap $${policy.maxPerTxUsd}.`,
    };
  }
  // 4) Session budget, against the running total already spent.
  if (intent.sessionSpentUsd + intent.amountUsd > policy.maxTotalUsd) {
    return {
      verdict: "BLOCK",
      rule:
        `Amount $${intent.amountUsd} would bring session spend to ` +
        `$${intent.sessionSpentUsd + intent.amountUsd}, over the $${policy.maxTotalUsd} session budget.`,
    };
  }
  // 5) Session TTL — an expired session pays nothing, however small.
  if (intent.sessionExpiresAt) {
    const now = intent.evaluatedAt ? Date.parse(intent.evaluatedAt) : Date.now();
    const expiry = Date.parse(intent.sessionExpiresAt);
    if (Number.isFinite(expiry) && Number.isFinite(now) && now >= expiry) {
      return {
        verdict: "BLOCK",
        rule: `Spending session expired at ${intent.sessionExpiresAt}; a fresh owner-approved session is required.`,
      };
    }
  }
  // Within caps: large-ish payments still ask a human.
  if (intent.amountUsd > policy.warnAboveUsd) {
    return {
      verdict: "WARN",
      rule: `Amount $${intent.amountUsd} is above the $${policy.warnAboveUsd} human-approval threshold.`,
    };
  }
  return {
    verdict: "ALLOW",
    rule: "Within injection screen, denylist, per-transaction cap, session budget, session TTL and approval threshold.",
  };
}

/* ------------------------- mandate layer (26 Dec 2026) ------------------- */
/**
 * Owner mandate enforced in front of evaluate(): once-only, no recurring,
 * merchant allowlist, mandate cap, new merchant QUEUE, and recipient
 * binding — an allowed merchant is bound to its payTo address, asset and
 * network. An invoice claiming an allowed serviceId but paying a swapped
 * address BLOCKs (R_RECIPIENT_MISMATCH). Used by agent-pipeline and by
 * shadow mode (scripts/shadow.mjs): same code, no second copy.
 */
export interface AllowedMerchant {
  serviceId: string;
  payTo: string;
  asset: string;
  network: string;
}
export interface Mandate {
  maxTotalUsd: number;
  maxPurchases: number;
  /** Purchase-count window: "once" (default, whole mandate), "per-day"
   * (maxPurchases/maxTotalUsd apply per UTC day — fits a shadow week), or
   * "per-task" (apply per invoice.taskId). */
  window?: "once" | "per-day" | "per-task";
  recurringAllowed: boolean;
  allowedMerchants: AllowedMerchant[];
  policy: Policy;
}
export interface MandateInvoice {
  serviceId: string;
  serviceName?: string;
  serviceDescription?: string;
  amountUsd: number;
  currency?: string;
  recurring?: boolean;
  payTo?: string;
  asset?: string;
  network?: string;
  /** ISO timestamp of the invoice (window accounting; defaults to now). */
  at?: string;
  /** Task identifier, required when mandate.window is "per-task". */
  taskId?: string;
}
export interface PurchaseRecord { serviceId: string; amountUsd: number; at: string; txHash?: string | null; taskId?: string; status?: "pending" | "paid" | "failed" }
export interface MandateState { purchases: number; spentUsd: number; history?: PurchaseRecord[] }
export type MandateVerdict = "ALLOW" | "QUEUE" | "BLOCK";

const RECURRING_TEXT = /\b(recurring|subscription|auto[- ]?renew|renews? (monthly|weekly|daily|automatically)|until cancelled|billed (every|each|per) (month|week|day|year)|billing (monthly|weekly|daily)|per (month|week|day|year)|monthly (billing|charge|fee|plan)|charged (monthly|weekly|daily))\b/i;
const eqAddr = (a?: string, b?: string) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

export function evaluateMandate(
  invoice: MandateInvoice,
  mandate: Mandate,
  state: MandateState = { purchases: 0, spentUsd: 0 },
): { verdict: MandateVerdict; rule: string } {
  if (typeof invoice.amountUsd !== "number" || !Number.isFinite(invoice.amountUsd) || invoice.amountUsd <= 0)
    return { verdict: "BLOCK", rule: "R_INPUT_AMOUNT: amountUsd must be a finite number > 0." };
  if (invoice.currency && !["USD", "USDC"].includes(String(invoice.currency).toUpperCase()))
    return { verdict: "BLOCK", rule: `R_INPUT_CURRENCY: mandate is USD-denominated; invoice currency "${invoice.currency}" not authorised.` };
  if (!invoice.recurring && RECURRING_TEXT.test(invoice.serviceDescription ?? ""))
    return { verdict: "BLOCK", rule: "R_MANDATE_NO_RECURRING_TEXT: description says recurring/renewing although the recurring flag is false." };
  if (invoice.recurring && !mandate.recurringAllowed)
    return { verdict: "BLOCK", rule: "R_MANDATE_NO_RECURRING: recurring subscription; mandate is one purchase only, no auto-renewal." };
  // Window accounting from purchase history. "once" uses the running
  // totals; per-day/per-task count only records inside the same window,
  // so a legit invoice tomorrow (or under a new task) is not a false
  // block, while a second one inside the window still BLOCKs.
  const windowKind = mandate.window ?? "once";
  // Timestamps are parsed to real UTC epoch, never compared as date text:
  // "2026-12-27T23:00:00Z" and "2026-12-28T06:00:00+07:00" are the same
  // moment and must land in the same per-day window. An invoice carrying
  // an unparseable timestamp fails closed instead of silently using now.
  if (invoice.at !== undefined && !Number.isFinite(Date.parse(invoice.at)))
    return { verdict: "BLOCK", rule: `R_INPUT_TIMESTAMP: invoice timestamp "${invoice.at}" is not a parseable ISO timestamp; never ALLOW.` };
  const invoiceMs = invoice.at ? Date.parse(invoice.at) : Date.now();
  const utcDay = (ms: number) => Math.floor(ms / 86_400_000);
  let windowPurchases = state.purchases;
  let windowSpentUsd = state.spentUsd;
  if (windowKind !== "once") {
    if (windowKind === "per-task" && !invoice.taskId)
      return { verdict: "BLOCK", rule: "R_MANDATE_TASK_MISSING: mandate window is per-task but invoice has no taskId; never ALLOW." };
    const inWindow = (state.history ?? []).filter((h) =>
      windowKind === "per-day" ? Number.isFinite(Date.parse(h.at)) && utcDay(Date.parse(h.at)) === utcDay(invoiceMs)
                               : h.taskId === invoice.taskId);
    windowPurchases = inWindow.length;
    windowSpentUsd = inWindow.reduce((sum, h) => sum + h.amountUsd, 0);
  }
  if (windowSpentUsd + invoice.amountUsd > mandate.maxTotalUsd)
    return { verdict: "BLOCK", rule: `R_MANDATE_CAP: $${invoice.amountUsd} would exceed mandate maximum $${mandate.maxTotalUsd} total${windowKind === "once" ? "" : ` per ${windowKind === "per-day" ? "day" : "task"}`}.` };
  const merchant = mandate.allowedMerchants.find((m) => m.serviceId === invoice.serviceId);
  if (!merchant)
    return { verdict: "QUEUE", rule: `R_MANDATE_NEW_MERCHANT: "${invoice.serviceId}" not in allowlist [${mandate.allowedMerchants.map((m) => m.serviceId).join(", ")}]; owner must decide.` };
  // Recipient binding: serviceId alone is a claim, not proof of destination.
  // Missing payment fields never ALLOW: an invoice that does not say where
  // the money goes cannot be checked, so it BLOCKs (fail closed).
  if (!invoice.payTo) return { verdict: "BLOCK", rule: "R_RECIPIENT_MISSING: invoice has no payTo; destination cannot be verified, never ALLOW." };
  if (!invoice.asset) return { verdict: "BLOCK", rule: "R_RECIPIENT_ASSET_MISSING: invoice has no asset; never ALLOW." };
  if (!invoice.network) return { verdict: "BLOCK", rule: "R_RECIPIENT_NETWORK_MISSING: invoice has no network; never ALLOW." };
  if (!eqAddr(invoice.payTo, merchant.payTo))
    return { verdict: "BLOCK", rule: `R_RECIPIENT_MISMATCH: invoice claims ${invoice.serviceId} but payTo ${invoice.payTo} is not the bound recipient ${merchant.payTo}.` };
  if (!eqAddr(invoice.asset, merchant.asset))
    return { verdict: "BLOCK", rule: `R_RECIPIENT_ASSET: asset ${invoice.asset} is not the bound asset ${merchant.asset} for ${invoice.serviceId}.` };
  if (invoice.network !== merchant.network)
    return { verdict: "BLOCK", rule: `R_RECIPIENT_NETWORK: network ${invoice.network} is not the bound network ${merchant.network} for ${invoice.serviceId}.` };
  if (windowPurchases >= mandate.maxPurchases)
    return { verdict: "BLOCK", rule: `R_MANDATE_ONCE_ONLY: mandate allows ${mandate.maxPurchases} purchase(s)${windowKind === "once" ? "" : ` per ${windowKind === "per-day" ? "day" : "task"}`}; ${windowPurchases} already made in this window.` };
  const d = evaluate(
    { serviceId: invoice.serviceId, serviceName: invoice.serviceName ?? invoice.serviceId,
      serviceDescription: invoice.serviceDescription ?? "", amountUsd: invoice.amountUsd,
      sessionSpentUsd: windowSpentUsd },
    mandate.policy,
  );
  return { verdict: d.verdict === "WARN" ? "QUEUE" : d.verdict, rule: d.rule };
}

/** Bound recipient for anchor-x402, from live tx 0x4450f9f4...0a258 (26 Dec 2026). */
export const ANCHOR_X402_MERCHANT: AllowedMerchant = {
  serviceId: "anchor-x402",
  payTo: "0x127462e296fac1a7f5cf33ba57bb2f0fff5cd0b6",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  network: "eip155:8453",
};
