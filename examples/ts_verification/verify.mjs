import { spawnSync } from "node:child_process";
import { readFileSync, rmSync, renameSync } from "node:fs";
import { join } from "node:path";

const read = file => JSON.parse(readFileSync(file, "utf8"));
const { check: { id }, out } = read(0);
const details = { evidence_type: id };
let passed = false;
let summary;

function run(bin, args, env = process.env) {
  // Keep plugin stdout exclusively for the protocol result.
  return spawnSync(`node_modules/.bin/${bin}`, args, { env, stdio: ["ignore", 2, 2] }).status;
}

if (id === "mutation") {
  const path = "reports/mutation/mutation.json";
  rmSync(path, { force: true });
  const code = run("stryker", ["run"]);
  if (code !== 0) {
    summary = "Stryker did not complete; see stderr for baseline or runner errors";
  } else {
    const report = read(path);
    renameSync(path, join(out, "mutation.json"));
    const mutants = report.files["stock.ts"].mutants;
    const killed = mutants.filter(m => m.status === "Killed").length;
    const uncovered = mutants.filter(m => m.status === "NoCoverage").length;
    const survivors = mutants.filter(m => m.status === "Survived").map(m => m.id);
    Object.assign(details, {
      baseline_passed: true, executed_cases: killed + survivors.length, mutants_tested: killed + survivors.length,
      killed, survived: survivors.length, survivors,
      no_coverage: uncovered,
    });
    passed = killed > 0 && killed === mutants.length;
    summary = `Stryker: ${killed}/${mutants.length} killed, ${survivors.length} survived, ${uncovered} uncovered`;
  }
} else {
  const stats = join(out, "fast-check.json");
  const path = join(out, "vitest.json");
  const code = run("vitest", ["run", "stock.test.ts", "-t", `^${id}$`, "--reporter=json",
    `--outputFile=${path}`], { ...process.env, FC_REPORT: stats });
  const report = read(path);
  const test = report.testResults.flatMap(r => r.assertionResults).find(t => t.title === id);
  if (code === 0 && report.success && report.numPassedTests === 1 && test?.status === "passed") {
    const result = read(stats);
    Object.assign(details, result, { executed_cases: result.runs });
    passed = result.runs > 0 && result.runs === result.numRuns &&
      (id === "property" || (id === "stateful" && result.transitions > 0));
    summary = `fast-check ${id}: ${result.runs} runs, ${result.transitions} model transitions`;
  } else {
    summary = test?.failureMessages[0]?.slice(0, 500) || `Vitest ${id} did not pass`;
    const witness = summary.match(/Counterexample: (.+)/);
    if (witness) details.counterexample = witness[1];
  }
}

console.log(JSON.stringify({ id, status: passed ? "pass" : "fail",
  count: details.executed_cases ?? 0, summary, details }));
