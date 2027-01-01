-- FORNX-552: audit checkpoint receipts are append-only evidence. The store
-- only ever INSERTs them; these triggers make a buggy or careless UPDATE or
-- DELETE (through any connection that keeps the schema) fail instead of
-- silently rewriting or dropping a countersigned receipt.
--
-- This is a guard, not a trust anchor: a party with direct SQLite access can
-- still drop the triggers, and the cloud's own copy (ADR-0012 §8.1) remains
-- the anchor, exactly as the 0012 migration states.
CREATE TRIGGER IF NOT EXISTS audit_checkpoints_no_update
BEFORE UPDATE ON audit_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'audit_checkpoints is append-only: UPDATE refused');
END;

CREATE TRIGGER IF NOT EXISTS audit_checkpoints_no_delete
BEFORE DELETE ON audit_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'audit_checkpoints is append-only: DELETE refused');
END;
