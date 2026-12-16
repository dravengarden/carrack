-- Allow routine monotonic Google OAuth token refreshes (grant_revision >=
-- reservation-time escrow binding) on the exact same enrolled shadow sink
-- without deadlocking in-flight reserved generations across hourly refreshes.
-- Per-attempt write grants and sink evidence continue to require exact equality
-- against live credential_health.grant_revision, and v2_shadow_fresh_sink
-- continues to bind exact sink_id, account_id, grant_id, endpoint_generation,
-- capability_revision, health, and refresh-interlock clearance.

DROP TRIGGER v2_shadow_proof_live_health;

CREATE TRIGGER v2_shadow_proof_live_health BEFORE INSERT ON v2_shadow_proofs
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_generation_escrow_bindings b USING(reservation_id)
 JOIN v2_shadow_fresh_keyring k USING(enrollment_id) JOIN v2_shadow_fresh_sink s USING(enrollment_id,activation_seq)
 WHERE g.reservation_id=NEW.reservation_id AND k.key_id_set_digest_hex=b.key_id_set_digest_hex AND s.grant_revision>=b.grant_revision)
BEGIN SELECT RAISE(ABORT,'shadow proof requires live exact escrow and sink health'); END;

DROP TRIGGER v2_shadow_commit_current_authority;

CREATE TRIGGER v2_shadow_commit_current_authority BEFORE UPDATE OF state ON v2_shadow_generations
WHEN NEW.state='committed' AND (
 NOT EXISTS(SELECT 1 FROM v2_shadow_generation_escrow_bindings b JOIN v2_shadow_fresh_keyring k ON k.enrollment_id=OLD.enrollment_id
   JOIN v2_shadow_fresh_sink s ON s.enrollment_id=OLD.enrollment_id AND s.activation_seq=OLD.activation_seq
   WHERE b.reservation_id=OLD.reservation_id AND b.key_id_set_digest_hex=k.key_id_set_digest_hex AND s.grant_revision>=b.grant_revision)
 OR NEW.planned_object_count!=(SELECT COUNT(*) FROM v2_shadow_current_sink_winners WHERE reservation_id=NEW.reservation_id)
 OR EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses i WHERE i.reservation_id=NEW.reservation_id)
 OR EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=NEW.reservation_id AND a.state='live')
 OR (NEW.kind='successor_repair' AND NOT EXISTS(SELECT 1 FROM v2_shadow_supersession_links l JOIN v2_shadow_repair_authorities a ON a.reservation_id=l.successor_reservation_id
     JOIN v2_shadow_repair_source_pins p ON p.pin_id=a.source_pin_id
     WHERE l.successor_reservation_id=NEW.reservation_id AND l.incident_id=NEW.repair_incident_id AND p.retained_until_ms>NEW.terminal_at_ms
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=l.incident_id)))
)
BEGIN SELECT RAISE(ABORT,'shadow commit requires live escrow, complete current attempt sets and exact repair link'); END;
