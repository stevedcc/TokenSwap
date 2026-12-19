# Design records

Why tswap is built the way it is. These are records of decisions, not user guides.

- [multi-machine-keying.md](multi-machine-keying.md): the keyring of wrapped shares, slots, enrolment, the vault password.
- [hardware-backends.md](hardware-backends.md): the hardware backends (YubiKey, TPM, Secure Enclave), their status and what has been verified.
- [ssh-agent-wire.md](ssh-agent-wire.md): the byte layouts of the broker's ssh-agent endpoint.
- [refactoring-plan.md](refactoring-plan.md): the phased refactoring plan.
- [2026-12-171-bootstrap-spike.md](2026-12-171-bootstrap-spike.md): #171 spike: YAML and JSON parsers, exact source spans, NativeAOT.
- [2026-12-171-bootstrap-design.md](2026-12-171-bootstrap-design.md): #171 design for `tswap extract`: detection, the marker vocabulary, `plain-type`, the rewrite, the briefs.
- [2026-12-pq-inventory.md](2026-12-pq-inventory.md): every public-key dependency, what a copied vault folder exposes now (classically) and later (post-quantum), and the plan.
- [2026-12-secretlocator-plan.md](2026-12-secretlocator-plan.md): the plan for moving extract's reading and detection layers into the `SecretLocator` project, in three stages.
