import {readFileSync} from 'node:fs';
import {validateTolerances, compareJsonLexical} from './parity.mts';

const {cases, tolerances} = JSON.parse(readFileSync(0, 'utf8'));
const rules = validateTolerances(tolerances, 'indraloom.toml');
const today = new Date().toISOString().slice(0, 10);
for (const rule of rules) {
  if (rule.expires && rule.expires < today) throw Error(`Expired tolerance ${rule.name}`);
  if (rule.cases.some(id => !cases.some(c => c.id === id))) throw Error(`Unknown case in ${rule.name}`);
}
const rows = cases.map(c => ({id: c.id, ...compareJsonLexical(c.reference, c.candidate,
    rules.filter(r => r.cases.includes(c.id)))}));
console.log(JSON.stringify(rows));
