// See ../more.py. Prints [[writer, value name, text], ...].
const yaml = require('js-yaml');
const values = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
const outputs = Object.entries(values).flatMap(([name, value]) => {
  const document = { a: 1, k: { in: [{ p: value, q: 2 }] }, z: 3 };
  return [
    ['js-yaml', name, yaml.dump(document)],
    ['js-yaml, no folding', name, yaml.dump(document, { lineWidth: -1 })],
    ['js-yaml, width 40', name, yaml.dump(document, { lineWidth: 40 })],
    ['js-yaml, double quotes', name, yaml.dump(document, { forceQuotes: true, quotingType: '"' })],
    ['js-yaml, flow', name, yaml.dump(document, { flowLevel: 0 })],
  ];
});
process.stdout.write(JSON.stringify(outputs));
