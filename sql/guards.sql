-- sql/guards.sql
-- Invariants Served: INV-1, INV-17, AM-7, AM-13, AM-25, AM-61

CREATE OR REPLACE FUNCTION g_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'APPEND_ONLY %', TG_TABLE_NAME; END $$;

DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['event','event_reject','manifest_rev','keyring_pub','roster'] LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS ao_row ON %I', t);
    EXECUTE format('DROP TRIGGER IF EXISTS ao_trunc ON %I', t);
    EXECUTE format('CREATE TRIGGER ao_row BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION g_append_only()', t);
    EXECUTE format('CREATE TRIGGER ao_trunc BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION g_append_only()', t);
  END LOOP; END $$;

-- ticket immutability & VOID terminal (A9 / AM-61)
CREATE OR REPLACE FUNCTION g_ticket() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'TICKET_NO_DELETE'; END IF;
  IF (NEW.tid, NEW.dp_id, NEW.day_no, NEW.kind, NEW.win_idx, NEW.shard, NEW.slot_no, NEW.rank,
      NEW.code_payload, NEW.hh_ref, NEW.issued_srv)
     IS DISTINCT FROM
     (OLD.tid, OLD.dp_id, OLD.day_no, OLD.kind, OLD.win_idx, OLD.shard, OLD.slot_no, OLD.rank,
      OLD.code_payload, OLD.hh_ref, OLD.issued_srv)
  THEN RAISE EXCEPTION 'TICKET_IMMUTABLE'; END IF;
  IF OLD.status = 1 AND NEW.status = 0 THEN RAISE EXCEPTION 'TICKET_VOID_TERMINAL'; END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS g_ticket ON ticket;
CREATE TRIGGER g_ticket BEFORE UPDATE OR DELETE ON ticket FOR EACH ROW EXECUTE FUNCTION g_ticket();

-- cap non-decrease after publish (AM-13 / AM-57)
CREATE OR REPLACE FUNCTION g_cap() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.cap < NEW.issued THEN RETURN NEW; END IF;
  IF NEW.cap < OLD.cap AND EXISTS (SELECT 1 FROM day_plan d WHERE d.dp_id = NEW.dp_id AND d.day_no = NEW.day_no AND d.published_rev IS NOT NULL)
  THEN RAISE EXCEPTION 'CAP_DECREASE'; END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS g_cap ON win_shard;
CREATE TRIGGER g_cap BEFORE UPDATE OF cap ON win_shard FOR EACH ROW EXECUTE FUNCTION g_cap();

-- window order validation
CREATE OR REPLACE FUNCTION g_win_order() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM win p WHERE p.dp_id = NEW.dp_id AND p.day_no = NEW.day_no AND p.win_idx < NEW.win_idx AND p.s > NEW.s)
  OR EXISTS (SELECT 1 FROM win n WHERE n.dp_id = NEW.dp_id AND n.day_no = NEW.day_no AND n.win_idx > NEW.win_idx AND n.s < NEW.s)
  THEN RAISE EXCEPTION 'WIN_ORDER'; END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS g_win_order ON win;
CREATE CONSTRAINT TRIGGER g_win_order AFTER INSERT OR UPDATE OF s ON win
  DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW EXECUTE FUNCTION g_win_order();

-- view update with ticket join (AM-59 / FLAW-62)
DROP VIEW IF EXISTS v_redeem_effective CASCADE;
CREATE VIEW v_redeem_effective AS
SELECT e.device_id, e.seq, e.event_id, e.tid, e.recv_srv, e.body,
       t.dp_id AS t_dp, t.day_no AS t_day, t.win_idx AS t_win, t.shard AS t_shard, t.kind AS t_kind
FROM event e JOIN ticket t ON t.tid = e.tid
WHERE e.type = 0 AND NOT e.quarantined
  AND NOT EXISTS (SELECT 1 FROM event r
                  WHERE r.type = 1 AND NOT r.quarantined AND (r.body->>'target') = (e.body->>'eventId'));
