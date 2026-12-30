#!/bin/sh
# Runs in more.py's Debian container: every writer that Debian packages. /work is this folder's parent (read only), /out takes the outputs.
set -eu
apt-get -qq update
apt-get -qq install -y --no-install-recommends gcc g++ libjansson-dev libcjson-dev nlohmann-json3-dev rapidjson-dev libyaml-cpp-dev \
    php-cli php-yaml php-symfony-yaml default-jdk-headless libjackson2-databind-java libjackson2-dataformat-yaml libgoogle-gson-java \
    yq node-js-yaml cargo librust-serde-json-dev librust-serde-yaml-dev >/dev/null 2>/tmp/apt.err || { cat /tmp/apt.err >&2; exit 1; }
dpkg-query -W -f '${Package} ${Version}\n' libjansson4 libcjson1 nlohmann-json3-dev rapidjson-dev libyaml-cpp-dev php-cli php-yaml \
    php-symfony-yaml libjackson2-databind-java libjackson2-dataformat-yaml libgoogle-gson-java libyaml-snake-java yq python3 node-js-yaml rustc \
    librust-serde-json-dev librust-serde-yaml-dev > /out/versions.txt
cd /tmp
gcc -o write-c /work/more/write.c -ljansson -lcjson
g++ -std=c++20 -o write-cpp /work/more/write.cpp -lyaml-cpp
mkdir -p rust/src rust/.cargo
cp /work/more/write.rs rust/src/main.rs
printf '[package]\nname = "write"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nserde_json = "1"\nserde_yaml = "0.9"\n' > rust/Cargo.toml
printf '[source.crates-io]\nreplace-with = "debian"\n[source.debian]\ndirectory = "/usr/share/cargo/registry"\n' > rust/.cargo/config.toml
(cd rust && cargo build -q --offline)
jars=/usr/share/java
classpath=$jars/jackson-core.jar:$jars/jackson-annotations.jar:$jars/jackson-databind.jar:$jars/jackson-dataformat-yaml.jar:$jars/snakeyaml.jar:$jars/gson.jar
values=/work/values.json
./write-c $values > /out/c.json
./write-cpp $values > /out/cpp.json
./rust/target/debug/write $values > /out/rust.json
php /work/more/write.php $values > /out/php.json
java -cp $classpath /work/more/Write.java $values > /out/java.json
NODE_PATH=/usr/share/nodejs node /work/more/write-yaml.js $values > /out/js.json
# yq reads the document as YAML: \u escapes only for DEL, which it refuses raw, and for line breaks, which it would fold (YAML has no surrogate pairs).
PYTHONUTF8=1 python3 - <<'PY'
import json, subprocess
values = json.load(open("/work/values.json", encoding="utf-8"))
outputs = []
for name, value in values.items():
    document = {"a": 1, "k": {"in": [{"p": value, "q": 2}]}, "z": 3}
    outputs.append(["python repr", name, repr(document)])
    text = json.dumps(document, ensure_ascii=False)
    text = "".join(f"\\u{ord(c):04x}" if c in "\x7f\x85\u2028\u2029\ufeff" else c for c in text)
    for writer, options in (("yq", ["-y", "."]), ("yq, width 40", ["-y", "-w", "40", "."]), ("yq, JSON", ["."])):
        outputs.append([writer, name, subprocess.run(["yq", *options], input=text, stdout=subprocess.PIPE, encoding="utf-8", check=True).stdout])
json.dump(outputs, open("/out/yq.json", "w"))
PY
