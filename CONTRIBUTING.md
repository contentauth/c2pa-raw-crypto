# Contributing

We welcome contributions to this project!

Before you start, we ask that you understand the following guidelines.

## Code of conduct

This project adheres to the Adobe [code of conduct](CODE_OF_CONDUCT.md). By participating,
you are expected to uphold this code. Please report unacceptable behavior to
[Grp-opensourceoffice@adobe.com](mailto:Grp-opensourceoffice@adobe.com).

## Have a question?

Start by filing an issue. The existing committers on this project work to reach
consensus around project direction and issue solutions within issue threads
(when appropriate).

## Contributor license agreement

All third-party contributions to this project must be accompanied by a signed contributor
license agreement. This gives Adobe permission to redistribute your contributions
as part of the project. [Sign our CLA](https://opensource.adobe.com/cla.html). You
only need to submit an Adobe CLA one time, so if you have submitted one previously,
you are good to go!

Please note that the Adobe CLA is tied to each _individual_ contributor. We do not currently
have a mechanism to allow the CLA to be signed on behalf of an entire organization.

### Code reviews

All submissions should come in the form of pull requests and need to be reviewed
by project committers. Read [GitHub's pull request documentation](https://help.github.com/articles/about-pull-requests/)
for more information on sending pull requests.

Code submissions will need to pass all automated tests in place at the time of submission.
These include such things as Rust code format, Clippy/lint checks, and unit test coverage.

CI runs build checks and tests for the supported platform and feature
combinations, with native code coverage collected on stable Rust and ordinary
unit tests on the minimum supported Rust version. GitHub Actions workflows are
checked with `actionlint`.
When updating an action, retain a full commit SHA in `uses` and a comment naming
the corresponding version or branch; Dependabot maintains these references.
Pinned Rust toolchain actions must specify the toolchain explicitly.

#### Public API compatibility

API compatibility is checked by the existing release process, not a separate
snapshot gate. `semver_check = true` in `release-plz.toml` enables
`cargo-semver-checks` during release PR preparation. The pinned release action
installs release-plz 0.4.2 and cargo-semver-checks 0.51. It compares against the
latest published crate downloaded from the configured registry (crates.io by
default), rather than a manually approved Git snapshot. The first published
1.0 release becomes the stable baseline for subsequent releases.

Release-plz 0.4.2 invokes the checker without feature flags, using its default
feature heuristic. For this crate that enables `rust_native_crypto`, `serde`,
and `openssl` on the native release runner. The combined public API contains
the no-backend/native-only API, Serde implementations, and OpenSSL helpers and
error conversions; backend selection changes implementation, not factory
signatures. When adding conditional public APIs or experimental features,
verify that this selection still includes all supported exports. If an API is
available only with a feature disabled, check that configuration explicitly;
do not assume the combined check covers it.

Locally, `cargo semver-checks check-release --release-type minor` uses the same
feature heuristic and latest published baseline. Use `--default-features` for
default-only checks, `--only-explicit-features` for no-backend checks,
`--only-explicit-features --features rust_native_crypto` for native-only checks,
or `--only-explicit-features --features openssl` for OpenSSL-only checks.
Use `--all-features` for the combined
configuration.

Release-plz checks with `--release-type minor`, using major-required findings
to select a breaking version bump and include a report in the release PR.
This is version planning, not a guarantee that every PR is nonbreaking.
While pre-1.0, breaking changes increment the minor series. After 1.0,
removals or incompatible signature, field, trait-bound, or encoding changes
require a major release and migration notes. Review intentional breaking
changes and the proposed release version explicitly; do not disable checks
just to make a release pass.

CI independently runs warnings-denied Clippy and downstream-style contract
and example tests for default, no-backend, native-only, OpenSSL-only, and
combined features. Wasm retains its native/no-backend checks and intentional
OpenSSL rejection. Semver checking is structural and cannot establish
behavioral compatibility, encoding stability, platform support, or downstream
adoption: those still require tests, documentation review, and release evidence.

Before opening a pull request, run
`cargo deny --all-features check bans licenses sources` to check dependency policy.
Duplicate-version exceptions in `deny.toml` are bounded to specific dependency
generations so compatible updates do not require policy changes. Remove these
exceptions when the dependencies converge on a single generation.

Release automation publishes before generating the next release PR so the new
tags are available when calculating versions. It does not cancel an active
release run, and branch cleanup only removes branches associated with closed
release PRs that are not used by any open PR.

#### crates.io trusted publishing

The publishing job in `.github/workflows/release.yml` uses crates.io trusted
publishing. The pinned release-plz action v0.5.147 installs release-plz 0.4.2,
which handles the OIDC exchange itself. Only that job receives `id-token: write`;
do not set `CARGO_REGISTRY_TOKEN` or add `crates-io-auth-action`.
`RELEASE_PLZ_ORG_TOKEN` is still required for GitHub checkout, release PRs,
tags, and releases; it is separate from registry authentication.

Before enabling this workflow on `main`, a crate owner must add a trusted
publisher at [the crate's settings](https://crates.io/crates/c2pa_raw_crypto/settings)
under **Trusted Publishing**, using these exact values:

| Field | Value |
| --- | --- |
| Publisher | GitHub |
| Repository owner | `contentauth` |
| Repository name | `c2pa-raw-crypto` (hyphens, not underscores) |
| Workflow filename | `release.yml` (not a path or the workflow display name) |
| Environment | Leave empty; the job does not use a GitHub environment |

Environments are [optional on crates.io](https://crates.io/docs/trusted-publishing);
this workflow retains its existing `main` push trigger without adding one.
The workflow no longer uses `CRATES_IO_ORG_TOKEN`; do not delete the shared
organization secret as part of this migration.

Run `actionlint .github/workflows/release.yml` for static validation.
This cannot verify the authenticated OIDC exchange locally: GitHub issues the
identity token inside an eligible Actions job, and release-plz skips trusted
publishing in dry-run mode. A successful no-op run also does not prove registry
authentication; the exchange must be verified when a real publication is due.

#### Release version policy

While the crate is pre-1.0, feature commits on `main` start a new minor series.
This is enforced by `features_always_increment_minor` in `release-plz.toml`,
so the next release after 0.3.0 is 0.4.0, not 0.3.1. Let release-plz regenerate
the release PR with that version before merging it; do not merge the stale
0.3.1 release PR.

The 0.3 maintenance baseline is the existing `v0.3.0` tag
(`c134e9bd1c1c88ddea4c9e09c124631e1422b9e5`), before the new algorithms
and subsequent dependency updates. If a 0.3 maintenance branch is needed,
create it from that tag, not from current `main`, and cherry-pick only the
intended fixes. Creating or publishing a maintenance release is a separate
operation; this policy does not create a branch, move a tag, or publish a crate.

#### 1.0 release gate

The release work is not complete merely because local checks pass. Before
tagging 1.0, complete and record the following on the release issue:

- Publish the contract corrections in a 0.x release first, recording its
  version and commit. Publication requires a separate authorized release step.
- Update `c2pa-rs` to that published version and record the downstream PR or
  commit and successful relevant CI/integration results. An explicitly agreed
  equivalent downstream release rehearsal may substitute; a local unit test
  is not evidence of adoption.
- Record commands, toolchains, platforms, and results for default, no-backend,
  native-only, OpenSSL-only, and combined test/lint configurations, doctests,
  the executable public example, dependency policy, packaging, and the
  release process's API compatibility report.
- Confirm supported-platform CI, including MSRV 1.96.0, browser Wasm/WASI
  without OpenSSL, and the documented device build-only targets. Local macOS
  results do not prove other platform support.
- Review the release process's semver report, proposed version, and contract
  documentation, and record the actual stable release commit and published
  version. The published 1.0 crate establishes the initial stable baseline.
  Resolve the milestone issues' remaining evidence requirements explicitly;
  do not infer completion from an implementation commit.

Pre-1.0 downstream migration includes stricter ES curve/DER input checks and
the validator factories' stronger `Send + Sync` return types. Code explicitly
spelling the old factory function-pointer or container types may need updates.
The traits remain externally implementable, existing algorithm text formats
remain unchanged, and the public OpenSSL mutex remains available under the
existing feature. Any future removal of that supported mutex requires a proper
breaking release (for example 2.0), not an unstable-feature exception.

We encourage you to raise an issue in GitHub before starting work on a major addition to the crate.
This will give us an opportunity to discuss API design and avoid duplicate efforts.

### Pull request titles

Titles of pull requests that target a long-lived branch such as _main_ or a release-specific branch should follow [conventional commits](https://www.conventionalcommits.org/en/v1.0.0/#specification). The repository's [commit lint rules](https://github.com/contentauth/c2pa-rs/blob/main/.commitlintrc.yml) require that the first word of the pull request title must be one of the following:

- `fix`
- `feat`
- `chore`
- `update`
- `doc`

If more detail is warranted, add a blank line and then continue with sentences (these sentences should be punctuated as such) and paragraphs as needed to provide that detail. There is no need to word-wrap this message.

For example:

```text
feat: Introduce a new API to validate 1.0 claims

Repurpose existing v2 API for 0.8 compatibility (read: no validation) mode.
```

The conventional commit message requirement does not apply to individual commits within a pull request, provided that those commits will be squashed when the PR is merged and the resulting squash commit does follow the conventional commit requirement. This may require the person merging the PR to verify the commit message syntax when performing the squash merge.  

TIP: For single-commit PRs, ensure the commit message conforms to the conventional commit requirement, since by default that will also be the title of the PR.

## From contributor to committer

We love contributions from our community! If you'd like to go a step beyond contributor
and become a committer with full write access and a say in the project, you must
be invited to the project. The existing committers employ an internal nomination
process that must reach lazy consensus (silence is approval) before invitations
are issued. If you feel you are qualified and want to get more deeply involved,
feel free to reach out to existing committers to have a conversation about that.

## Security issues

Do not create a public GitHub issue for any suspected security vulnerabilities. Instead, please file an issue through [Adobe's HackerOne page](https://hackerone.com/adobe?type=team). 
For more information on reporting security issues, see [SECURITY.md](SECURITY.md).
