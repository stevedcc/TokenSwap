<?php
// See ../more.py. Prints [[writer, value name, text], ...].
require 'Symfony/Component/Yaml/autoload.php';
use Symfony\Component\Yaml\Yaml;

$values = json_decode(file_get_contents($argv[1]), true, 512, JSON_THROW_ON_ERROR);
$outputs = [];
foreach ($values as $name => $value) {
    $document = ['a' => 1, 'k' => ['in' => [['p' => $value, 'q' => 2]]], 'z' => 3];
    $json = fn(int $flags) => json_encode($document, $flags | JSON_THROW_ON_ERROR);
    foreach ([
        'php json' => $json(0),
        'php json, pretty' => $json(JSON_PRETTY_PRINT),
        'php json, unescaped' => $json(JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
        'php json, hex' => $json(JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT),
        'php json twice' => json_encode($json(0), JSON_THROW_ON_ERROR),
        'php yaml' => yaml_emit($document, YAML_UTF8_ENCODING),
        'php yaml, any encoding' => yaml_emit($document),
        'symfony yaml' => Yaml::dump($document, 9),
        'symfony yaml, inline' => Yaml::dump($document, 1),
        'symfony yaml, literal' => Yaml::dump($document, 9, 2, Yaml::DUMP_MULTI_LINE_LITERAL_BLOCK),
        'php var_export' => var_export($document, true),
        'php print_r' => print_r($document, true),
    ] as $writer => $text)
        $outputs[] = [$writer, (string)$name, $text];
}
echo json_encode($outputs, JSON_THROW_ON_ERROR);
