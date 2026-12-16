---
description: "Consult checked-in billing rules and typed observation requirements before evaluating executor costs."
---

# Executor billing rules

Carrack keeps cloud-executor billing semantics in
`config/executor-billing/*.json`. These checked-in, source-linked rule
observations answer how a provider meters traffic, scopes allowance, accrues
credits, resets a billing period, and prices overage. They are not dispatch
authority.

Every rule has an observation time and maximum age. Before paid work begins,
the provider adapter must reject a stale rule, fetch live account, plan, quota,
and billing facts, compare them with the rule, and emit a typed observation.
The control plane reserves against that fresh observation with checked integer
arithmetic. A provider documentation or API mismatch blocks dispatch until the
rule is reviewed and refreshed; it must not silently select the cheaper
interpretation.

Runtime observations, API responses, account identifiers, invoices, and
credentials remain private run evidence. Git contains only public billing
semantics, reviewed price facts, their source URLs, and freshness limits.

## Vultr Cloud Compute

The current public rule is in
`config/executor-billing/vultr-cloud-compute.json`:

- only outbound transfer consumes bandwidth; inbound transfer is unmetered;
- the account receives 2,048 decimal GB of free bandwidth at the start of each
  UTC calendar month, without hourly accrual;
- the free account pool resets monthly and does not carry forward;
- each running instance adds its plan allowance hourly, using 672 billing
  hours per month;
- purchased bandwidth, when present, is another account credit;
- overage is the positive remainder after outbound usage exceeds the sum of
  free, accrued-instance, and purchased credits; and
- the observed overage price is USD 0.01 per decimal GB.

For the selected `vc2-1c-1gb` plan, the observed plan facts are 1,024 GB of
monthly bandwidth, USD 5 monthly maximum, and USD 0.007 per hour. These values
are drift detectors, not permission to skip the live API.

The quota equation is:

```text
credits_gb = free_bandwidth_credits
           + instance_bandwidth_credits
           + purchased_bandwidth_credits
available_gb = credits_gb - gb_out
overage_cost_microusd = overage_gb * overage_microusd_per_gb
```

The operator quota check fetches `/v2/account/bandwidth`, `/v2/instances`,
and `/v2/plans` immediately before dispatch. It verifies the checked-in rule,
the selected plan, zero current overage, and enough account-wide outbound
capacity for the complete campaign. Its
output preserves separate free, instance, and purchased credits; collapsing
them would hide the difference between immediately available monthly credit
and hourly accrual.

Official sources:

- <https://docs.vultr.com/support/platform/billing/how-is-bandwidth-usage-calculated>
- <https://docs.vultr.com/support/platform/billing/how-are-bandwidth-caps-calculated>
- <https://docs.vultr.com/support/platform/billing/what-is-the-bandwidth-overage-rate>

## AWS Lightsail

The public semantic snapshot is in
`config/executor-billing/aws-lightsail.json`.

Lightsail counts both instance inbound and outbound traffic against allowance,
but charges overage only for qualifying outbound traffic. Instance allowance
is pooled by account, Region, AWS bundle group, and UTC billing month. It is
earned from contributed instance seconds, does not carry between months, and
is not reset by deleting and recreating an instance. Overage price is
Region-specific; the observed Tokyo price is USD 0.14 per decimal GB.

Carrack therefore reserves Lightsail against combined source ingress and R2
egress. Vultr uses outbound-only reservation. The two providers must never
share one generic `bytes transferred` shortcut even when they run the same
finite shard.

Official sources:

- <https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-faq-data-transfer-allowance.html>
- <https://aws.amazon.com/lightsail/pricing/>

## Adding another provider

Add one `carrack-executor-billing-rule/v1` document and extend
`ops/check-executor-billing-rules`. Record at least:

1. metered and excluded traffic directions;
2. allowance scope, period, allocation timing, and carry-forward behavior;
3. overage direction, unit, currency, and price scope;
4. selected-plan facts needed to detect drift;
5. observation time, maximum age, and primary provider sources; and
6. the live API fields and fail-closed comparison used before dispatch.

Do not record a price without a freshness boundary, infer account availability
from a marketing plan table, or treat a delayed billing value as permission to
increase a reservation.
