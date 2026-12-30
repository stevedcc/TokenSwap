#!/usr/bin/env python3
"""Regenerates outputs.json: every value of values.json as real JSON and YAML writers print it (#553).

Run it in this folder. It needs python3 with PyYAML (and libyaml), ruby, node, go and jq.
Each output is a JSON object with the value inside a list, among other keys; "twice" is that text as a string in JSON.
"""
import json
import os
import subprocess
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "values.json"), encoding="utf-8") as file:
    VALUES = json.load(file)


class Literal(str):
    pass


class Folded(str):
    pass


for dumper in (yaml.SafeDumper, yaml.CSafeDumper):
    dumper.add_representer(Literal, lambda d, s: d.represent_scalar("tag:yaml.org,2002:str", str(s), style="|"))
    dumper.add_representer(Folded, lambda d, s: d.represent_scalar("tag:yaml.org,2002:str", str(s), style=">"))


def document(value):
    return {"a": 1, "k": {"in": [{"p": value, "q": 2}]}, "z": 3}


def python_outputs(value):
    for ascii_only in (True, False):
        for indent in (None, 2):
            yield f"python json, ascii {ascii_only}, indent {indent}", json.dumps(document(value), ensure_ascii=ascii_only, indent=indent)
        inner = json.dumps(document(value), ensure_ascii=ascii_only)
        yield f"python json twice, ascii {ascii_only}", json.dumps({"o": inner}, ensure_ascii=ascii_only)
    for name, dumper in (("pyyaml", yaml.SafeDumper), ("pyyaml libyaml", yaml.CSafeDumper)):
        for unicode in (True, False):
            def dump(data, **options):
                return yaml.dump(data, Dumper=dumper, allow_unicode=unicode, **options)

            of = f"{name}, unicode {unicode}"
            for style in (None, "'", '"'):
                for width in (80, 30, 4096):
                    yield f"{of}, style {style}, width {width}", dump(document(value), default_style=style, width=width)
            yield f"{of}, literal", dump(document(Literal(value)))
            yield f"{of}, folded", dump(document(Folded(value)))
            yield f"{of}, top level", dump({"p": value})
            yield f"{of}, flow", dump(document(value), default_flow_style=True)
            yield f"{of}, json inside", dump(document(json.dumps(document(value), ensure_ascii=not unicode)))


def jq_outputs(value):
    text = json.dumps(document(value))
    for name, options in (("jq", ["."]), ("jq ascii", ["-a", "."]), ("jq compact", ["-c", "."]), ("jq twice", ["tojson"])):
        yield name, subprocess.run(["jq", *options], input=text, capture_output=True, text=True, check=True).stdout


def program_outputs(command, folder=HERE):
    """A program that reads values.json's path as its argument and prints [[writer, value name, text], ...]."""
    printed = subprocess.run([*command, os.path.join(HERE, "values.json")], cwd=folder, capture_output=True, check=True).stdout
    return json.loads(printed)


def version(*command):
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip().splitlines()[0]


outputs = [(writer, name, text) for name, value in VALUES.items()
           for source in (python_outputs, jq_outputs) for writer, text in source(value)]
outputs += program_outputs(["ruby", "write.rb"])
outputs += program_outputs(["node", "write.js"])
with tempfile.TemporaryDirectory() as temporary:
    binary = os.path.join(temporary, "write.exe" if os.name == "nt" else "write")
    subprocess.run(["go", "build", "-o", binary, "."], cwd=os.path.join(HERE, "go"), check=True)
    outputs += program_outputs([binary])

# The same text from several writers once.
writers = {}
for writer, name, text in outputs:
    writers.setdefault((name, text), []).append(writer)
versions = {
    "python": version("python3", "--version"), "pyyaml": yaml.__version__, "libyaml": ".".join(map(str, yaml._yaml.get_version())),
    "ruby": version("ruby", "-e", "puts RUBY_VERSION"), "psych": version("ruby", "-rpsych", "-e", "puts Psych::VERSION"),
    "node": version("node", "--version"), "go": version("go", "env", "GOVERSION"), "jq": version("jq", "--version"),
}
with open(os.path.join(HERE, "outputs.json"), "w", encoding="ascii", newline="\n") as file:
    file.write('{"versions": ' + json.dumps(versions) + ',\n"outputs": [\n')
    file.write(",\n".join(json.dumps({"value": name, "writers": by, "text": text}) for (name, text), by in writers.items()))
    file.write("\n]}\n")
print(f"{len(outputs)} outputs, {len(writers)} of them different")
