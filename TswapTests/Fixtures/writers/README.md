# What real JSON and YAML writers print

`outputs.json` holds the values of `values.json` as real writers print them, for `RealWritersTests` (#553): Python's `json`, PyYAML (its own writer
and libyaml's), Ruby's Psych and `json`, Go's `encoding/json` and go-yaml v2 and v3, Node, and jq. The versions are in the file.

`python3 write.py` makes it again. Every value holds `Qz7vStart`, `Mid4kx` and `Wq9End`, which the test looks for in what
`tswap run` lets through. None of them is a secret.

Four values end in a line break, as a key file does. `ingest` leaves it off when it stores them; the writers print the value with it, as a
program that read the file would.

Renovate leaves `go/go.mod` alone (`renovate.json5`): its versions are the ones that `outputs.json` was made with.
