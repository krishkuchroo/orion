// Fails the build when the JavaScript a first page load needs is over the budget (gzipped).
// "First load" = the scripts index.html names, plus everything they import statically. Chunks
// behind a dynamic import() (the graph library, the code highlighter) are not counted.
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const BUDGET_KB = 200;
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../orion/ui/static");
const html = readFileSync(join(root, "index.html"), "utf8");

const entries = [...html.matchAll(/<(?:script|link)[^>]+(?:src|href)="([^"]+\.js)"/g)].map((m) => m[1].replace(/^\//, ""));
const seen = new Set();
const todo = [...entries];
while (todo.length) {
  const file = todo.pop();
  if (seen.has(file)) continue;
  seen.add(file);
  const code = readFileSync(join(root, file), "utf8");
  // static imports only: `import ... from "./x.js"`, `import "./x.js"`, `export ... from "./x.js"`
  for (const m of code.matchAll(/(?:^|[;\s}])(?:import|export)\s*(?:[\w*${}\s,]+\s*from\s*)?["'](\.{1,2}\/[^"']+\.js)["']/g)) {
    todo.push(join(dirname(file), m[1]).replace(/\\/g, "/"));
  }
}

let total = 0;
for (const file of [...seen].sort()) {
  const kb = gzipSync(readFileSync(join(root, file))).length / 1024;
  total += kb;
  console.log(`  ${kb.toFixed(1).padStart(7)} kB gzip  ${file}`);
}
console.log(`first-load JavaScript: ${total.toFixed(1)} kB gzipped (budget ${BUDGET_KB} kB)`);
if (entries.length === 0) {
  console.error("bundle-size: index.html names no script, so nothing was measured");
  process.exit(1);
}
if (total > BUDGET_KB) {
  console.error(`bundle-size: over budget by ${(total - BUDGET_KB).toFixed(1)} kB`);
  process.exit(1);
}
