import { writeFileSync } from "node:fs";
import fc from "fast-check";
import { expect, test } from "vitest";
import { Stock } from "./stock";

const options = { seed: 233, numRuns: 100 };
const delta = fc.integer({ min: -8, max: 8 });

function record(runs: number, transitions: number) {
  if (process.env.FC_REPORT) {
    writeFileSync(process.env.FC_REPORT, JSON.stringify({ ...options, runs, transitions }));
  }
}

test("property", () => {
  let runs = 0;
  fc.assert(fc.property(delta, n => {
    const stock = new Stock();
    const valid = [0, 1, 2, 3, 4, 5].includes(n);
    expect(stock.change(n)).toBe(valid);
    expect(stock.units).toBe(valid ? n : 0);
    runs++;
  }), options);
  record(runs, 0);
});

class Change implements fc.Command<number[], Stock> {
  constructor(readonly n: number) {}
  check() { return true; }
  run(model: number[], stock: Stock) {
    const accepted = this.n < 0 ? -this.n <= model.length : this.n <= 5 - model.length;
    if (accepted) {
      if (this.n < 0) model.splice(this.n);
      else model.push(...Array(this.n).fill(1));
    }
    expect(stock.change(this.n)).toBe(accepted);
    expect(stock.units).toBe(model.length);
  }
  toString() { return `change(${this.n})`; }
}

test("stateful", () => {
  let runs = 0, transitions = 0;
  const commands = fc.commands([delta.map(n => new Change(n))], { maxCommands: 20 });
  fc.assert(fc.property(commands, sequence => {
    fc.modelRun(() => ({ model: [] as number[], real: new Stock() }), sequence);
    transitions += [...sequence].length;
    runs++;
  }), options);
  expect(transitions).toBeGreaterThan(0);
  record(runs, transitions);
});
