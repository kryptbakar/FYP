/* The console is many files that share one page. A name declared twice, or a page that a route names
   and no file has, stops the WHOLE console, and checking each file by itself does not see it.
   Run: node web/console/tests/load.test.js */
'use strict';
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = path.join(__dirname, '..');
const files = [...fs.readFileSync(path.join(dir, 'index.html'), 'utf8').matchAll(/<script[^>]*src="([^"?]+)/g)].map(m => m[1].replace(/^\//, ''));
let pass = 0, fail = 0;
const check = (name, ok, why) => { ok ? pass++ : fail++; console.log((ok ? '  PASS  ' : '  FAIL  ') + name + (ok ? '' : ': ' + why)); };
const src = Object.fromEntries(files.map(f => [f, fs.readFileSync(path.join(dir, f), 'utf8')]));

check('index.html loads the console', files.length > 8, files.join(', '));
let err = null;
try { new vm.Script(files.map(f => src[f]).join('\n;\n')); } catch (e) { err = e.message; }
check('all files parse as one page', !err, err);

const where = {};
for (const f of files) for (const m of src[f].matchAll(/^(?:async )?(?:function|const|let|class) (\w+)/gm)) (where[m[1]] ||= new Set()).add(f);
const twice = Object.entries(where).filter(([, w]) => w.size > 1).map(([n, w]) => `${n} in ${[...w].join(' and ')}`);
check('no name is declared twice', !twice.length, twice.join('; '));

const app = src[files.find(f => f.endsWith('/app.js'))];
const views = [...app.matchAll(/view: (\w+)/g)].map(m => m[1]), lost = views.filter(v => !where[v]);
check(`every route has its page (${views.length})`, views.length > 30 && !lost.length, lost.join(', '));
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
