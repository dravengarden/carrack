---
description: "Inspect Hawk and executor telemetry with bounded offline Clio plans and action-free replay."
---

# Carrack V2 telemetry and offline Clio replay

Use [summary](summary.toml), [consecutive failures](failures.toml),
[assignment stalls](stalls.toml) and [offline replay](replay.toml) on a
temporary local projection. Keep Control authoritative for assignments,
acceptance and reconciliation.

## What Hawk can show

The 2026-12-13 read-only pilot found two log shapes. Hawk journald rows
carry `_SYSTEMD_UNIT`. Executor rows use `service.namespace=carrack`,
`service.name=telemetry-spool`, `host.id` and `systemd.unit`. The last field
identifies the original service, including recorders and uploaders. Filtering
only by service name mixes their events. JSON in either message body needs
decoding before binding Clio fields.

- The V2 journal showed systemd starts and successful exits without assignment
  evidence. A clean exit says nothing about a backup. The runner now emits
  disabled, V1 gate hold, poll and assignment events separately. A validated start and
  terminal row share task ID, attempt, enrollment, task kind and frozen plan
  digest. Use enrollment and digest to correlate with Control. Dataset identity
  cannot be inferred from a service name.
- A local failure such as `missing_source` used to disappear after a valid
  reconciliation acknowledgement. Inspect `work_outcome`, `code` and
  `disposition` together. A pending result can follow successful computation.
  Two submission attempts mean one retry of identical evidence. Assignment
  latency includes polling and acknowledgement. A lease fence can end work
  before submission.
- Materializer failures previously carried free-form request errors. New cycle
  rows include stage or transport code and, after claim validation, task and
  attempt. Legacy verified receipts and completed cycles are different counts.
  A receipt can precede a local cleanup failure. Heartbeat acknowledgements
  measure contact only.
- Fetch timer rows carry pool, generation and duration. Success includes
  imported, resumed and byte counts. Signal-specific import failures distinguish
  rejected and previously parked batches. Count timer failures separately to
  avoid counting one incident twice. Upload rows distinguish credential refresh,
  relay and verification failures. Verified bytes can recur on retries.

## Bounded local pilot

Run from the repository root with Bash, jq and Clio 0.3.0. This uses the
read-only VictoriaLogs query endpoint. No service pushdown option, server,
live configuration, actions or credentials are needed. Keep the temporary
directory local. The [projection](project.jq) selects known event fields
and discards message bodies. It maps the event family to Clio `msg` and
keeps the failure code in `attributes.code`. Sorting the flat LogFs input
by event time avoids replaying delayed uploads in arrival order.

```bash
set -euo pipefail
d=docs/clio
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/logs"
for name in summary failures stalls; do
  clio plan check --file "$d/$name.toml"
done
clio rule check --config "$d/replay.toml"
until_ms=$(date +%s%3N)
since_ms=$((until_ms - 1800000))
query='_time:30m (_SYSTEMD_UNIT:~"^carrack-(hawk-materializer|telemetry-fetch(-virginia)?|v2-backup-runner|(hawk-backup|hawk-batch|executor)-heartbeat)[.]service$" OR (service.namespace:=carrack service.name:=telemetry-spool systemd.unit:=carrack-telemetry-spool.service))'
curl -fsSG --max-time 20 http://127.0.0.1:6302/select/logsql/query \
  --data-urlencode "query=$query | fields _time,_msg,_SYSTEMD_UNIT,systemd.unit,host.id | limit 2000" |
  jq -sc 'if length >= 2000 then error("shorten query window") else .[] end' |
  jq -c -f "$d/project.jq" | jq -sc 'sort_by(.ts_ms)[]' > "$tmp/logs/active.jsonl"
test -s "$tmp/logs/active.jsonl"
sed "s/^evaluation_ms = .*/evaluation_ms = $until_ms/" "$d/stalls.toml" > "$tmp/stalls.toml"
clio plan check --file "$tmp/stalls.toml"
for file in "$d/summary.toml" "$d/failures.toml" "$tmp/stalls.toml"; do
  clio plan run --file "$file" --dir "$tmp/logs" --profile constrained \
    --max-wall-ms 10000 --from "$since_ms" --to "$until_ms" --json
done
for rule in repeated-failure assignment-stall; do
  clio replay --config "$d/replay.toml" --rule "$rule" --dir "$tmp/logs" \
    --profile constrained --max-wall-ms 10000 --since "$since_ms" --until "$until_ms" --json
done
```

## Reading the results

- Summary groups terminal observations by family, outcome, code and disposition.
  Use `timed` as the latency denominator. Older rows lacking durations use
  -1 in the first histogram bucket. Zero bytes can mean no byte field.
  Counts describe observations, including retransmissions.
- Failures counts three consecutive failed or pending observations per unit,
  host, family and enrollment within a 15-minute TTL. Starts are excluded.
  Signal failure details have no success counterpart and are excluded too.
  The replay rule instead requires three bad observations and no success in
  a five-minute window. It clears on observed success.
- Stalls pairs task and attempt. A start without a terminal observation before
  five minutes is a candidate for inspection. The template clock is fixed
  for offline tests. Always replace it with the evidence cutoff as above.
  The stall replay emits an episode for a missed deadline. Empty windows
  freeze state, so check later completions directly.
- Both rules use one-minute steps and five seconds of lateness. The sample
  thresholds are diagnostic choices. Long legitimate jobs, delayed or lost
  logs, truncated windows and missing starts can all distort detection.
  Check coverage, overflow, invalid fields, gaps, late rows, track loss and
  warmup. Bounds are 128 groups or tracked keys per template. Complete
  coverage applies only to projected rows. An empty result cannot prove
  healthy operation. Replay delivery flags are hypothetical and both action
  lists are empty.

## Offline smoke test

For a deterministic run without Hawk, replace the block from `until_ms=`
through the curl pipeline with these lines. Keep the remaining checks and
loops unchanged.

```bash
since_ms=1799999400000
until_ms=1800000900000
jq -nc -f "$d/example.jq" | jq -c -f "$d/project.jq" > "$tmp/logs/active.jsonl"
```

The [synthetic input](example.jq) yields three pending results with
`missing_source`, one success after retry, one failure streak and one stall
for `a/1`. Expect firing and clearing transitions for repeated failures and
one firing transition for the stall.
