#!/usr/bin/env python3
"""Regenerates outputs-more.json: values.json as more JSON and YAML writers print it, in C, C++, Rust, Java, PHP, JavaScript and .NET (#553).

Needs podman or docker, and the network: the writers come from Debian's packages and from NuGet, inside containers that are thrown away.
The outputs are as in write.py's file.
"""
import json
import os
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEBIAN = "docker.io/library/debian:trixie"
DOTNET = "mcr.microsoft.com/dotnet/sdk:11.0"
PACKAGES = {"Newtonsoft.Json": "13.0.4", "YamlDotNet": "18.1.2"}
PROJECT = f"""<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net11.0</TargetFramework>
<ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup><ItemGroup>
{"".join(f'<PackageReference Include="{name}" Version="[{version}]" />' for name, version in PACKAGES.items())}</ItemGroup></Project>"""

engine = shutil.which("podman") or shutil.which("docker")
if not engine:
    raise SystemExit("more.py needs podman or docker")

with tempfile.TemporaryDirectory() as out:
    def run(image, command):
        subprocess.run([engine, "run", "--rm", "--security-opt", "label=disable", "-v", f"{HERE}:/work:ro", "-v", f"{out}:/out", image, "sh", "-c", command], check=True)

    run(DEBIAN, "sh /work/more/debian.sh")
    with open(os.path.join(out, "write.csproj"), "w", encoding="ascii") as file:
        file.write(PROJECT)
    run(DOTNET, "mkdir /tmp/w && cd /tmp/w && cp /out/write.csproj . && cp /work/more/write.cs.txt Program.cs && "
                "dotnet build -v q --nologo -o bin && dotnet bin/write.dll /work/values.json > /out/dotnet.json")
    outputs = []
    for source in ("c", "cpp", "rust", "java", "php", "js", "yq", "dotnet"):
        with open(os.path.join(out, source + ".json"), encoding="utf-8") as file:
            outputs += json.load(file)
    with open(os.path.join(out, "versions.txt"), encoding="ascii") as file:
        versions = dict(line.split() for line in file) | PACKAGES

# The same text from several writers once.
writers = {}
for writer, name, text in outputs:
    writers.setdefault((name, text), []).append(writer)
with open(os.path.join(HERE, "outputs-more.json"), "w", encoding="ascii", newline="\n") as file:
    file.write('{"versions": ' + json.dumps(versions) + ',\n"outputs": [\n')
    file.write(",\n".join(json.dumps({"value": name, "writers": by, "text": text}) for (name, text), by in writers.items()))
    file.write("\n]}\n")
print(f"{len(outputs)} outputs, {len(writers)} of them different")
