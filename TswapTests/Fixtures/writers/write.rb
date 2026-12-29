# See write.py.
require 'json'
require 'psych'

outputs = JSON.parse(File.read(ARGV[0], encoding: 'UTF-8')).flat_map do |name, value|
  document = { 'a' => 1, 'k' => { 'in' => [{ 'p' => value, 'q' => 2 }] }, 'z' => 3 }
  [
    ['psych', name, Psych.dump(document)],
    ['psych, no folding', name, Psych.dump(document, line_width: -1)],
    ['psych, width 40', name, Psych.dump(document, line_width: 40)],
    ['ruby json', name, JSON.generate(document)],
    ['ruby json, ascii', name, JSON.generate(document, ascii_only: true)],
    ['ruby json, script safe', name, JSON.generate(document, script_safe: true)],
    ['ruby json, pretty', name, JSON.pretty_generate(document)]
  ]
end
puts JSON.generate(outputs, ascii_only: true)
