# Contributing to Simplicity Unchained

Bug reports, documentation, tests and code are all welcome.

The [README](README.md#repository) describes the directories. Keep changes to one crate where you can.

Funded addresses depend on the derivation and checks in `policy`. Never change [its test vectors](policy/tests/frozen.txt) for an existing profile version. Add a new version instead.

## Issues

Open an issue first for bug reports, feature requests and larger changes. Small fixes can go straight to a pull request.

## Pull Requests

1. Fork the repository and create a branch from `development`.
2. Make your changes, including tests where applicable.
3. Ensure CI checks pass.
4. Open a PR against `development` describing what was changed and why.
5. Keep PRs focused, one logical change per PR. Split large changes into sequential PRs if needed.

## Coding Conventions

- Run `cargo fmt` before every commit.
- The project targets zero `clippy` warnings with `-D warnings`. Fix all warnings introduced by your changes.
- Use `thiserror` for library errors. Avoid `unwrap()` outside of tests and examples.
- Keep the public API surface minimal. Only `pub` what downstream crates genuinely need, and add `///` doc comments to all new public items.
- Adding a new dependency requires justification. Prefer `[workspace.dependencies]` entries and avoid floating version requirements.
- Add unit tests under a `#[cfg(test)]` module in the same file.

## Running

See the [service](service/README.md#start) and the [command-line walkthrough](cli/README.md).

## Reporting Bugs

Open a GitHub issue including:

1. What happened vs. what you expected.
2. A minimal command sequence or code snippet to reproduce the issue.
3. Your OS, Rust version (`rustc --version`), and commit hash.
4. Relevant error output with sensitive data redacted.

For security-sensitive issues, please follow responsible disclosure and contact the maintainers privately before opening a public issue.

## Licence

By contributing to this project you agree that your contributions are released under the [CC0 1.0 Universal](LICENCE) licence, the same licence that covers the project.
