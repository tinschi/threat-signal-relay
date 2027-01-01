# Preview field tests

No production result has been verified for the public reporter yet.
The [automated test history](validation.md) uses synthetic data. This
register is reserved for reviewed, privacy-safe observations from real
installations running the public code.

## Check a deployment locally

1. Use an isolated preview project with no provider credentials. Leave
   optional reputation lookups off. Record the TSR tag or commit and the
   software versions. Do not change firewall rules or expose a new service.
2. Select one trusted WAN. Check ownership, clock synchronization, sensor
   placement, exclusions and the actual interface in [setup](reporter.md#source-checks).
3. Review existing observations privately against **Run checks** and the
   preview counters. For example, an inbound block alone should never
   create an AbuseIPDB report. A repeated alert on one port stays below
   the default scan threshold. Use [Test mode](reporter.md#test-mode) for
   missing comparison cases.
4. Verify that there were no live deliveries. Distinguish an observed
   mismatch from a missing data source. Mark anything you could not check
   as **untested**. Stop and use the [private route](../SECURITY.md) for a
   possible safety issue.

## Copyable summary

```text
TSR tag or commit
Platform and software versions
Firewall format and capture position (generic)
Inputs enabled and source mode
WAN mode and port threshold
Observation type (field preview or synthetic replay)
Expected result for each destination
Observed result for each destination
Outcome (pass, mismatch, inconclusive or untested)
Live submissions (must be zero for this procedure)
Limitations and synthetic reproduction, if available
```

Use approximate counts only when they cannot identify the operator.
Omit dates and times of individual events, addresses, identifiers,
hostnames, location, user names, payloads, private URLs, screenshots
and original logs. Review any summary before sharing. A field preview
does not establish that a provider would accept a live report.

## Reviewed observations

No entries yet. Each future entry should link to a sanitized summary,
identify the exact build, describe the result and list any untested steps.
