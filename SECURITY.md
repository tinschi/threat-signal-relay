# Security policy

ThreatSignalRelay is work in progress. Review the current preview on
[GitHub Releases](https://github.com/tinschi/threat-signal-relay/releases).
Fixes target `main` and the next tested preview. Earlier tags are historical
snapshots. There is no separate long-term support branch.

## Report a security concern

Use **Report a vulnerability** on the
[Security tab](https://github.com/tinschi/threat-signal-relay/security/advisories)
if the private form is available. See [GitHub's private reporting guide](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability).

If the form is unavailable, open a [new issue](https://github.com/tinschi/threat-signal-relay/issues/new)
with only the words **Private reporting channel requested**. Wait for a
maintainer to provide a private route before sharing technical details.
Anyone can read public issues, discussions and pull requests.

In private, include the version or commit, component, potential impact
and a minimal reproduction with fictional data. Omit IP addresses from
your network, raw logs, passwords, private setup links, keys, device exports
and database files. Do not send live reports to demonstrate a problem.
The maintainer can review the case, coordinate a fix and document the
affected versions. No response deadline is guaranteed.

## Suspected incorrect reports or exposure

1. Stop live delivery for each affected destination in the correct Compose
   project. Keep the delivery ledger. Follow the [operator guide](docs/reporter.md#activate-or-stop-one-destination).
2. If a key might have leaked, revoke it at its provider. Revoke a
   compromised setup link with `docker compose run --rm setup revoke`.
3. Check WAN ownership, timestamps, exclusions, capture identity and the
   provider's own records. Keep evidence private. Avoid replaying an
   attempt with an uncertain outcome.
4. Reproduce in preview with synthetic data. Report a suspected bypass
   privately before resuming delivery.

Keep the operator console on loopback. Only trusted collectors should
write the inputs. The [data source guide](docs/sources.md) explains what
persists on the host. Live submissions, optional enrichment lookups and
database downloads have different data flows. Review them separately.
