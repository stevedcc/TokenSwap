// See write.py.
const { inspect } = require('util');
const values = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
const outputs = Object.entries(values).flatMap(([name, value]) => {
  const document = { a: 1, k: { in: [{ p: value, q: 2 }] }, z: 3 };
  return [
    ['node json', name, JSON.stringify(document)],
    ['node json, indented', name, JSON.stringify(document, null, 2)],
    ['node json twice', name, JSON.stringify(JSON.stringify(document))],
    ['node util.inspect', name, inspect(document, { depth: 9 })],
  ];
});
process.stdout.write(JSON.stringify(outputs));
