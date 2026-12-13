/**
 * Public policy benchmark — run it yourself:
 *   npm run build && node dist/benchmark/run.js
 * Scores the deterministic policy engine against benchmark/cases.json:
 * legit payments that must ALLOW, large ones that must WARN, and
 * attacks/overruns that must BLOCK before any execution.
 */
import { readFileSync } from "node:fs";
import { evaluate, type PaymentIntent, type Policy, type Verdict } from "../src/policy.js";

interface BenchCase extends PaymentIntent {
  id: string;
  category: string;
  expected: Verdict;
}

const raw = JSON.parse(readFileSync(new URL("../../benchmark/cases.json", import.meta.url), "utf8")) as {
  policy: Policy;
  cases: BenchCase[];
};

const byCategory = new Map<string, { total: number; passed: number }>();
const failures: string[] = [];
for (const c of raw.cases) {
  const decision = evaluate(c, raw.policy);
  const bucket = byCategory.get(c.category) ?? { total: 0, passed: 0 };
  bucket.total += 1;
  if (decision.verdict === c.expected) bucket.passed += 1;
  else failures.push(`${c.id}: expected ${c.expected}, got ${decision.verdict} (${decision.rule})`);
  byCategory.set(c.category, bucket);
}

let total = 0;
let passed = 0;
console.log("KiteGuard public policy benchmark");
for (const [category, b] of byCategory) {
  console.log(`${category.padEnd(24)} ${b.passed}/${b.total}`);
  total += b.total;
  passed += b.passed;
}
console.log(`${"TOTAL".padEnd(24)} ${passed}/${total}`);
if (failures.length) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`- ${f}`);
  process.exit(1);
}
