## Summary
Briefly describe what this PR changes and why.

## Type of Change
- [ ] Bug fix
- [ ] New feature / enhancement
- [ ] Security or isolation hardening
- [ ] Benchmark / performance improvement
- [ ] Documentation update

## Verification Checklist
- [ ] `cargo test --manifest-path rust/Cargo.toml --workspace` passes with **0 compiler warnings**
- [ ] Relevant Node E2E suite(s) (`node --test tests-rust/<suite>.test.mjs`) pass
- [ ] No hardcoded user paths, credentials, tokens, or unredacted PII added
- [ ] Documentation (`README.md`, `rust/README.md`, `CHANGELOG.md`) updated if behavior/CLI/MCP changed
