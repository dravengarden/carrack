# Synthetic VictoriaLogs rows. Job a never finishes. Three others need
# reconciliation, then a later successful assignment clears the failure rule.
[[0,"a","started"], [1,"b","started"], [2,"b","pending"],
 [3,"c","started"], [4,"c","pending"], [5,"d","started"],
 [6,"d","pending"], [400,"e","started"], [401,"e","succeeded"]][] |
{_time:((1800000000 + .[0]) | todateiso8601),
 _SYSTEMD_UNIT:"carrack-v2-backup-runner.service",
 _msg:({event:"v2_assignment",task_id:.[1],attempt:1,enrollment_id:"example",
        outcome:.[2],code:"none",elapsed_ms:0} +
       (if .[2] == "started" then {}
        elif .[2] == "pending" then
          {work_outcome:"failed",code:"missing_source",disposition:"reconciliation_only",
           submit_attempts:1,elapsed_ms:1000}
        else
          {work_outcome:"succeeded",disposition:"already_accepted",
           submit_attempts:2,elapsed_ms:1000}
        end) | tojson)}
