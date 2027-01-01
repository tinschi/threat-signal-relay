# Contributing to ThreatSignalRelay

Start with a small, reproducible case. A correction to an example,
a clearer setup message or a regression test can help an operator avoid
a false report.

## Where to start

- Check the [known limits](docs/validation.md#known-limits) and
  [open issues](https://github.com/tinschi/threat-signal-relay/issues).
- For a suspected security issue or a way to cause incorrect submissions,
  use the [security policy](SECURITY.md) before posting details.
- For compatibility feedback, use the [preview test template](docs/field-tests.md).
  Keep raw evidence local. A few fictional events are easier to reproduce
  than an export from a production network.

## Prepare a change

1. Create a branch from `main` in your fork. Keep the change focused.
   Use English for project text and commit messages.
2. Keep the two destinations independent and start in preview. Preserve
   WAN ownership, handshake, correlation and duplicate checks. Include
   a test where an ambiguous or incomplete observation is held.
3. Run the checks below with Node.js 22+ and Python 3.12+ from the root.
   No API key, production service or live report is needed.

```sh
node --test tests/core.test.js tests/geo.test.js
python -m unittest discover -s tests -p 'test_*.py'
node bin/build.js
git diff --cached --check
node tests/check-project.cjs
```

4. Review the staged diff, including new files. The automated checks only
   catch some sensitive patterns. Use synthetic fixtures. Keep machine
   paths, original network identifiers, credentials, dashboards with real
   observations and generated artifacts out of Git.
5. Update docs and the **Unreleased** section of [CHANGELOG.md](CHANGELOG.md).
   Describe what changed, how to verify it and any remaining uncertainty
   in your pull request. The [checks workflow](.github/workflows/checks.yml)
   also exercises the browser, Docker, Grafana, Alloy and Loki.

## Maintainer release checklist

- Check the version in `VERSION`, UI, Compose images, provider user agent,
  README and changelog. Keep WIP status visible. Review the source archive.
- Wait for a successful **Check ThreatSignalRelay** run on the exact commit
  on `main`. Create an annotated tag matching `VERSION`, for example `v0.13`.
  Never move a published tag.
- The [preview workflow](.github/workflows/release.yml) verifies that run,
  builds the offline workspace and publishes a GitHub pre-release. Its
  notes link to the specific checks. Verify the attachments and hashes
  against a clean download. Keep any [field observations](docs/field-tests.md)
  separate from CI results. Record regressions and upgrade notes.
- For a local dry run, use `python bin/release.py` from a clean checkout.
  Only the workflow publishes. Generated files stay in `dist/`.
