# Contributing to foxy-core

Thanks for helping. Bug reports, protocol fixes, translations and new protocols are all welcome.

## Ground rules

- **Core stays pure.** No network I/O, no file I/O outside `store`, no OS calls, no clock reads, no randomness
  of its own. Need the network? Return an `IoSpec` and take the result through `report_io`. Need time or random
  bytes? Take them as arguments.
- **No telemetry**, ever.
- **Nothing silent.** An import entry that can't be used goes to `skipped` with a reason. A setting that can't
  be honoured becomes a reported gap.
- **Every setting is a form field.** No raw JSON or config-text editing. Add the field to the module's
  `FormSchema` and its rules to `validate`.
- **Typed plans.** Nothing from the UI side reaches the runner as config text, paths or scripts.
- **Exact or nothing.** A conversion to another engine (`outbound_sing_box`, `l3_sing_box`) or another client's
  format returns `None` rather than drop a setting.

## Workflow

1. Open an issue first for anything bigger than a bug fix, so we can agree on the shape.
2. Fork, branch from `main`, keep the change focused.
3. `cargo test --workspace` must pass. Add tests for new behaviour: unit tests next to the code, and a golden
   file when generation changes.
4. If you touch generation, review every golden diff and say why it changed in the PR.
5. Open a pull request describing **what** and **why**.

By contributing you agree your work is licensed under GPL-3.0-or-later.

## Code style

- `rustfmt` with the workspace defaults for new code.
- Doc comments explain *why*. The code shows *what*.
- Errors are `CoreError`. Validation messages are Fluent ids from `i18n/en/core.ftl`, never English strings.

## Adding a protocol

1. Create `crates/protocols/<name>` with `Cargo.toml` (`version.workspace = true` etc.) and implement
   `foxy_module::ProtocolModule`. Look at a protocol of the same engine for patterns (`trojan` for Xray,
   `tuic` for sing-box, `wireguard` for L3).
2. Add it to `[workspace.dependencies]`, as an optional dependency and feature of `foxy-core`, to the default
   features, and to `crates/core/src/registry.rs`.
3. Implement `parse` for its share link, and for `RawEntry::Usub` if [USUB](https://github.com/foxynetapp/usub)
   defines it.
4. Add the label and every field label and validation message to `i18n/en/core.ftl` (and other locales if
   you can).
5. Add tests: parse/export round-trips, validation, and a golden config.

## Adding or fixing a translation

Catalogs are [Fluent](https://projectfluent.org/) files in `i18n/<locale>/`: `core.ftl` (core's messages) and
`ui.ftl` (screen text). Copy `i18n/en/` to a new locale folder, translate the values, keep the ids. Register the
locale in `crates/core/src/i18n.rs`. Right-to-left locales also go in `is_rtl`.

## Reporting a security issue

Please don't open a public issue for vulnerabilities. Use GitHub's private vulnerability reporting on this
repository.

## For subscription providers

If you run a VPN service and want your subscriptions to import cleanly into Foxy and other clients, publish
[USUB](https://github.com/foxynetapp/usub). The spec, schema and examples are there.
