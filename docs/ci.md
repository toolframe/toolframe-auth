# CI and publishing

## Local validation

Use Python 3.14.7, uv 0.12.8 and Git. From the repository root:

```sh
python3.14 scripts/ci.py
```

The script needs access to PyPI. To retain the validated distributions, run the
following command.

```sh
artifact_dir=$(mktemp -d)
python3.14 scripts/ci.py --output "$artifact_dir/dist"
```

The output directory must be absent or empty. Validation starts with temporary
sources, an empty dependency wheelhouse, a fresh uv cache and fresh virtual
environments. It does not use the checkout's `.venv` or `dist`. All temporary
environments are removed on success or failure; artifacts are copied out only
after every check passes.

The script builds Auth with `uv build --no-sources`, producing the wheel from
the new sdist. It resolves the SDK and SQLite provider from the candidate's
runtime requirements and the project's development group.
Both distributions must pass `twine check --strict`, retain exact `LICENSE` and
`NOTICE` contents, and match the project's version, runtime dependencies and
license metadata. Twine 7.0.0 is pinned because 6.2.0 rejects metadata 2.5 emitted
by the current allowed Hatchling build backend.

The test environment installs the Auth, SDK and SQLite wheels with development
dependencies, checks Ruff lint and formatting in `src`, `tests` and `scripts`,
then runs `pytest -q` and `uv pip check`. A separate environment installs only the auth wheel, the SDK
wheel and real runtime dependencies; it checks imports from `site-packages`,
plugin entry-point loading, scrypt verification and dependency consistency.
SQLite is required for the integration tests and as a service when auth is
activated, but is not an auth Python runtime dependency. Neither environment
uses editable installs or `--no-deps`.

## GitHub Actions

`ci.yml` runs for pushes to `main`, pull requests, manual dispatch and calls from
the publish workflow. It runs the local script on `ubuntu-24.04`, Python 3.14.7 and
uv 0.12.8, then stores `toolframe-auth-dist` for seven days. Validation has a
20-minute timeout and read-only `contents` permission. Action versions are
pinned to full commit SHAs. The reusable workflow has no concurrency group that
could cancel its caller.

Package CI runs the Ruff hooks on tracked files, including Python scripts
with a shebang and no filename extension. Dispatch `quality.yml` to run the
same hooks separately.

Package validation keeps Ruff, pytest and pytest-asyncio at their development
lockfile versions. It selects the latest stable published Toolframe versions that
satisfy the candidate wheel and test requirements. The `toolframe-pypi-selection`
artifact contains the selected dependency wheels, their versions and SHA-256
digests in `latest/selection.json`, and the candidate wheel and sdist hashes
in `candidate.sha256`. Set `TOOLFRAME_CI_SELECTION` to a new absolute directory
to retain the dependency selection during a local run.

The latest SDK job verifies and reuses those wheels. The minimum SDK job uses
the declared inclusive SDK floor. It selects compatible test dependencies up to
the versions selected for this run. Both jobs load the candidate in an SDK worker and run package
tests. The weekly workflow tests latest, and a manual compatibility run tests
both endpoints against one candidate. Publishing waits for both and checks the
release files against `candidate.sha256` before upload.

`publish.yml` publishes to PyPI on manual dispatch only. Run it on an existing
tag named exactly `v<project.version>`. A branch ref or mismatched tag fails the
version gate. The reusable CI workflow validates the selected `github.sha`,
and publishing downloads only that run's validated artifact. The publishing
job has a 10-minute timeout and is the only job with `id-token: write`. It does
not rebuild the distributions. Duplicate uploads fail; existing files are not
silently skipped. Publish runs for the same tag are serialized without
cancelling an in-progress run.

## Publication

See [releasing](releasing.md) for dependency order, Trusted Publisher bindings, version tags and consumer installation checks.
