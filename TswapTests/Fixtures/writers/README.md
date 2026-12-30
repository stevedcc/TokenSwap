# What real JSON and YAML writers print

`outputs.json` holds the values of `values.json` as real writers print them, for `RealWritersTests` (#553): Python's `json`, PyYAML (its own writer
and libyaml's), Ruby's Psych and `json`, Go's `encoding/json` and go-yaml v2 and v3, Node, and jq. The versions are in the file.

`outputs-more.json` holds what more writers print, in C, C++, Rust, Java, PHP, JavaScript and .NET. `python3 more.py` makes it again, in
containers: the writers come from Debian's packages and from NuGet, so nothing of theirs is installed here. `more/write.cs.txt` isn't named
`.cs` because the test project would compile it.

`python3 write.py` makes `outputs.json` again. Every value holds `Qz7vStart`, `Mid4kx` and `Wq9End`, which the test looks for in what
`tswap run` lets through. None of them is a secret.

Four values end in a line break, as a key file does. `ingest` leaves it off when it stores them; the writers print the value with it, as a
program that read the file would.

Renovate leaves `go/go.mod` alone (`renovate.json5`): its versions are the ones that `outputs.json` was made with.
