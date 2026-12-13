// Node.js ES-module port of the ledger normalization protocol (X02).
import fs from "node:fs";

const BUGGY_NUMBER_MODE = process.argv.includes("--buggy-float");

function parseAmount(val) {
  if (val !== null && typeof val === "object" && !Array.isArray(val)) {
    const keys = Object.keys(val);
    if (keys.length === 1 && keys[0] === "$bigint" && typeof val.$bigint === "string" && /^-?\d+$/.test(val.$bigint)) {
      if (BUGGY_NUMBER_MODE) {
        return Number(val.$bigint);
      }
      return BigInt(val.$bigint);
    }
    throw new Error("INVALID_AMOUNT");
  }
  if (typeof val === "number" && Number.isInteger(val)) {
    return BUGGY_NUMBER_MODE ? val : BigInt(val);
  }
  throw new Error("INVALID_AMOUNT");
}

function encodeAmount(n) {
  return { $bigint: n.toString() };
}

function normTs(raw) {
  const dt = new Date(raw);
  if (Number.isNaN(dt.getTime())) {
    throw new Error("INVALID_TIMESTAMP");
  }
  return dt.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function sortedUnique(arr) {
  const s = new Set(arr.map((x) => String(x).normalize("NFC")));
  return Array.from(s).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

const raw = fs.readFileSync(0, "utf8");
const req = JSON.parse(raw);
const init = req.initial;

let balance = parseAmount(init.balance);
const initTags = sortedUnique(init.tags || []);
let tags = [...initTags];
const entries = [];
const observations = [];

for (const act of req.actions) {
  const aid = act.id;
  const op = act.op;
  let accepted = false;
  let err = null;
  try {
    const amt = parseAmount(act.amount);
    const zero = BUGGY_NUMBER_MODE ? 0 : 0n;
    if (amt <= zero) {
      throw new Error("NON_POSITIVE_AMOUNT");
    }
    if (op === "credit") {
      balance = balance + amt;
      accepted = true;
    } else if (op === "debit") {
      if (balance >= amt) {
        balance = balance - amt;
        accepted = true;
      }
    } else {
      throw new Error("UNSUPPORTED_OP");
    }
    if (accepted) {
      const entry = {
        id: aid,
        label: String(act.label ?? "").normalize("NFC"),
        ts: normTs(String(act.ts)),
        amount: encodeAmount(amt),
      };
      if (Object.prototype.hasOwnProperty.call(act, "memo")) {
        entry.memo = act.memo === null ? null : String(act.memo).normalize("NFC");
      }
      entries.push(entry);
      if (Array.isArray(act.tags)) {
        tags = sortedUnique([...tags, ...act.tags]);
      }
    }
  } catch (e) {
    err = e instanceof Error ? e.message : String(e);
  }
  observations.push({
    id: aid,
    accepted,
    error: err,
    state: {
      balance: encodeAmount(balance),
      tags: [...tags],
      entries: [...entries],
    },
    effects: [],
  });
}

const output = {
  schema: 1,
  case_id: req.case_id,
  initial: {
    balance: encodeAmount(parseAmount(init.balance)),
    tags: initTags,
    entries: [],
  },
  observations,
};
process.stdout.write(JSON.stringify(output) + "\n");
