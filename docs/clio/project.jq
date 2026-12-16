# Accept VictoriaLogs JSON lines. Never carry message text into LogFs.
def millis:
  capture("^(?<sec>[^.Z]+)(?:\\.(?<frac>[0-9]+))?Z$") |
  ((.sec + "Z" | fromdateiso8601) * 1000 + ((.frac // "") + "000" | .[:3] | tonumber));

def decode:
  if startswith("telemetry fetch complete ") then
    capture("bytes=(?<size>[0-9]+)$") |
    {event:"telemetry_fetch",outcome:"succeeded",bytes:(.size|tonumber)}
  elif startswith("telemetry upload verified ") then
    capture(" bytes=(?<size>[0-9]+) ") |
    {event:"telemetry_upload",outcome:"succeeded",bytes:(.size|tonumber)}
  elif startswith("telemetry upload failed:") then
    {event:"telemetry_upload",outcome:"failed",code:"legacy_upload"}
  else
    fromjson? | objects |
    if .event == "hawk_materialization_cycle_failed" then
      .outcome = "failed" | .code //= "legacy_cycle"
    elif .event == "hawk_materialization_claim_rejected" then
      .event = "hawk_materialization_cycle_failed" | .outcome = "failed" | .code = "claim_rejected"
    elif .state == "verified" and .task_id then
      {event:"legacy_receipt",outcome:"verified"}
    elif .accepted_at_ms and .heartbeat_after_seconds then
      {event:"heartbeat",outcome:"accepted"}
    else . end
  end;

(._SYSTEMD_UNIT // ."systemd.unit") as $unit |
(._msg | decode) as $e |
select($e.event | strings | test("^(v2_assignment|v2_runner|v2_poll|telemetry_upload|telemetry_fetch|telemetry_import|hawk_materialization_cycle_(completed|failed)|legacy_receipt|heartbeat)$")) |
select($e.event != "v2_assignment" or
  (($e.task_id | type) == "string" and ($e.attempt | type) == "number")) |
($e.event | sub("^hawk_materialization_cycle_.*";"materialization")) as $kind |
(if $kind == "legacy_receipt" or $e.code == "legacy_cycle" then "legacy_materialization" else $kind end) as $lane |
{ts_ms:(._time|millis),service:"carrack",level:(if $e.outcome == "failed" then "error" else "info" end),msg:$kind,code:$kind,
 fields:{
   lane:([$unit, ."host.id", $lane, $e.enrollment_id, $e.signal] | map(. // "") | join("/")),
   job:([$e.task_id, $e.attempt] | join("/")),
   outcome:$e.outcome,code:($e.code // "none"),elapsed_ms:($e.elapsed_ms // -1),
   disposition:($e.disposition // "none"),work_outcome:($e.work_outcome // "none"),
   plan_digest:$e.plan_digest,status:$e.status,stage:$e.stage,
   bytes:($e.bytes // 0),submit_attempts:($e.submit_attempts // 0)
 }}
