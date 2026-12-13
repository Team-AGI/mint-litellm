CREATE TABLE mint.policy_editor_drafts (
    instance_id mint.ident PRIMARY KEY,
    document jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    revision bigint NOT NULL DEFAULT 1,
    validated_sha256 text CHECK (validated_sha256 ~ '^[a-f0-9]{64}$')
);

GRANT SELECT, INSERT, UPDATE ON mint.policy_editor_drafts TO mint_control;
