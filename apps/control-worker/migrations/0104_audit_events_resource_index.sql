-- One of four migrations (0104-0107) that keep the Worker's periodic
-- maintenance off full-history scans. Before them four Cron queries spent
-- about 91% of the database's daily query time re-reading settled history
-- and overloaded D1's 10-second window.

-- Rejected planning containers: the retirement audit lookup was a nested scan
-- of every audit event for every rejected attempt.
CREATE INDEX audit_events_resource
    ON audit_events(resource_kind, resource_id, action);
