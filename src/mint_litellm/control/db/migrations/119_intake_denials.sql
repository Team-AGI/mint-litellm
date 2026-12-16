-- 승인하면서 정한 차단과 이후 별도로 건 차단을 구분한다.
ALTER TABLE mint.denials ADD COLUMN intake_id uuid REFERENCES mint.intakes(id);
CREATE INDEX denials_intake ON mint.denials (instance_id, intake_id)
    WHERE intake_id IS NOT NULL AND lifted_at IS NULL;
CREATE TRIGGER denials_intake_frozen BEFORE UPDATE ON mint.denials
    FOR EACH ROW EXECUTE FUNCTION mint.freeze_columns('intake_id');
