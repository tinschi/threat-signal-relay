# What the tests verify

[Current checks on main](https://github.com/tinschi/threat-signal-relay/actions/workflows/checks.yml?query=branch%3Amain)
· [Version history](../CHANGELOG.md) · [Field test register](field-tests.md)

The reporter tests use synthetic observations, simulated responses and
disposable state. Browser checks exercise setup and exports. Docker tests
run real containers with fictional inputs. Grafana renders a dashboard and
the stack exercises queries against Loki. No live report is sent to
AbuseIPDB or DShield. No production success rate is available.

## Reconstructed test history

Each link points to a successful push run on the commit behind the tag.
Counts come from the JavaScript and Python test summaries and the LogQL
integration result in the job log. A dash means no Python suite was
recorded. Browser scenarios and Docker checks are separate. Older runs
can expire under GitHub's retention policy. From v0.13 onward, follow
the check link in each [pre-release](https://github.com/tinschi/threat-signal-relay/releases).

| Tag | Commit | JavaScript | Python | LogQL queries | CI run |
| --- | --- | ---: | ---: | ---: | --- |
| [v0.12](https://github.com/tinschi/threat-signal-relay/tree/v0.12) | [`50bcd00`](https://github.com/tinschi/threat-signal-relay/commit/50bcd00468b19173bce7e5824a6883ff7aafd19b) | 41 | 92 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53178166464) |
| [v0.11](https://github.com/tinschi/threat-signal-relay/tree/v0.11) | [`f328ef8`](https://github.com/tinschi/threat-signal-relay/commit/f328ef844b661ade93bce1f1ce2d03a90ae30bc6) | 41 | 79 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53176347409) |
| [v0.10](https://github.com/tinschi/threat-signal-relay/tree/v0.10) | [`fe3311e`](https://github.com/tinschi/threat-signal-relay/commit/fe3311ed3acfd24be9050a95dbac1cb70879a716) | 41 | 73 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53175167531) |
| [v0.09](https://github.com/tinschi/threat-signal-relay/tree/v0.09) | [`fe2478d`](https://github.com/tinschi/threat-signal-relay/commit/fe2478d77a90b965f08523946b92eb50342aba50) | 41 | 63 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53173766716) |
| [v0.08](https://github.com/tinschi/threat-signal-relay/tree/v0.08) | [`b6e904d`](https://github.com/tinschi/threat-signal-relay/commit/b6e904d79b69b3f56bb7ab0144ed99921c5fd5af) | 41 | 56 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53139337948) |
| [v0.07](https://github.com/tinschi/threat-signal-relay/tree/v0.07) | [`a34a8bd`](https://github.com/tinschi/threat-signal-relay/commit/a34a8bd9801e4bbedab6369225e83db96304f954) | 41 | 51 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53138308453) |
| [v0.06](https://github.com/tinschi/threat-signal-relay/tree/v0.06) | [`38347d6`](https://github.com/tinschi/threat-signal-relay/commit/38347d6561cff7ecf8c0c7625e066082edcb08ce) | 41 | 48 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53135250865) |
| [v0.05](https://github.com/tinschi/threat-signal-relay/tree/v0.05) | [`2071220`](https://github.com/tinschi/threat-signal-relay/commit/2071220c5023e0d4f5490956c1794e1f71593fdc) | 41 | 43 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53134370987) |
| [v0.04](https://github.com/tinschi/threat-signal-relay/tree/v0.04) | [`13f34f0`](https://github.com/tinschi/threat-signal-relay/commit/13f34f09fdef880fe1c3862cca359ecdb6b90d46) | 41 | 33 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53131470605) |
| [v0.03](https://github.com/tinschi/threat-signal-relay/tree/v0.03) | [`f943881`](https://github.com/tinschi/threat-signal-relay/commit/f943881cc10d35adacee6825d16bad7b8beeeda0) | 41 | 19 | 14 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53072743156) |
| [v0.02](https://github.com/tinschi/threat-signal-relay/tree/v0.02) | [`2e2b1de`](https://github.com/tinschi/threat-signal-relay/commit/2e2b1de7a6e7d191602c23ec0ead3ea4f0373a4e) | 41 | 2 | 10 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53071074642) |
| [v0.01](https://github.com/tinschi/threat-signal-relay/tree/v0.01) | [`3cf64e3`](https://github.com/tinschi/threat-signal-relay/commit/3cf64e3ebd7d7bfb003ec0b724c47e904adc2bd6) | 36 | — | 8 | [Passed](https://github.com/tinschi/threat-signal-relay/actions/runs/53052866715) |

The early tags covered only the offline tools. The Docker reporter arrived
in v0.03. These counts describe the tests at each tag. They do not measure
field accuracy or provider acceptance.

## Reproduce a decision

Use [Test mode](reporter.md#test-mode) with the default two-port threshold.
All cases run with a fresh in-memory ledger. The two destinations have
different evidence rules.

| Synthetic observation | Expected outcome |
| --- | --- |
| Eligible inbound SYN blocked on an owned WAN | One DShield packet, no AbuseIPDB candidate |
| Repeated alert on one port | Below the two-port minimum |
| Two qualifying scan ports | Wait five minutes, then one scan if no stronger evidence arrives |
| Three correlated SSH failures during that wait | The failed login finding takes priority over the pending scan |
| Incomplete TCP connection | No AbuseIPDB candidate |
| Destination outside the owned WAN | Neither destination receives a candidate |

For the corresponding code see [simulation](../reporter/simulation.py),
[policy](../reporter/policy.py) and [tests](../tests/test_simulation.py).
The [contributor guide](../CONTRIBUTING.md) lists local commands.

## Known limits

- **Firmware and formats.** Compatible filterlog is the reporter's firewall
  input. UFW and FortiGate are offline imports. A passing fixture does not
  validate every firmware version or syslog wrapper.
- **Capture placement.** TSR requires matching public endpoints, original
  ports and plausible times. It cannot infer arbitrary address translation
  or recover missing traffic. A verified handshake does not prove intent.
- **Coverage.** A quiet log and a stalled exporter may look alike. Check the
  upstream source. See [folder limits](sources.md#keep-the-reader-healthy)
  for rotation, file size and polling budgets.
- **Honeypots.** The six adapters have different schemas. Only explicit
  Cowrie failures, including the supported T-Pot form, are login evidence.
  Verify [service health](collector.md#cowrie-service-health) after upgrades.
- **Provider responses.** An accepted transport does not prove DShield
  ingestion. A simulated response cannot validate real keys, account quotas
  or provider-side filters. See [delivery controls](reporter.md#activate-or-stop-one-destination).
- **Field validation.** Record only reviewed, sanitized summaries from
  preview installations using the [field test template](field-tests.md).
  Include a version or commit so the result can be reproduced.
