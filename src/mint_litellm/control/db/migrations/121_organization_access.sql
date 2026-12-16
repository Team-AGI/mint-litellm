-- 직원 연결이 있으면 같은 팀 안에서도 그 직원의 조직만 적용한다.
CREATE FUNCTION mint.subject_org(p_instance text, p_team text, p_user text)
RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, mint, pg_temp AS $$
    SELECT coalesce(
        (SELECT org_id FROM mint.org_bindings WHERE instance_id = p_instance
         AND subject_type = 'user' AND subject_id = p_user),
        (SELECT org_id FROM mint.org_bindings WHERE instance_id = p_instance
         AND subject_type = 'team' AND subject_id = p_team),
        (SELECT default_org_id FROM mint.settings WHERE instance_id = p_instance))
$$;
REVOKE ALL ON FUNCTION mint.subject_org(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mint.subject_org(text,text,text) TO mint_control, mint_plugin;

ALTER TABLE mint.signup_requests
    ADD COLUMN org_id mint.ident,
    ADD FOREIGN KEY (instance_id, org_id) REFERENCES mint.orgs(instance_id, org_id);

-- 초대의 조직·역할은 발급할 때 정하고, 가입자가 제출한 값으로 바꾸지 않는다.
CREATE TABLE mint.org_invitations (
    instance_id mint.ident NOT NULL,
    token_hash text NOT NULL CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    email text NOT NULL,
    org_id mint.ident NOT NULL,
    role text NOT NULL CHECK (role IN ('staff','admin')),
    created_by text NOT NULL,
    expires_at timestamptz NOT NULL,
    signup_id uuid,
    PRIMARY KEY (instance_id, token_hash),
    UNIQUE (instance_id, signup_id),
    FOREIGN KEY (instance_id, org_id) REFERENCES mint.orgs(instance_id, org_id),
    FOREIGN KEY (instance_id, signup_id) REFERENCES mint.signup_requests(instance_id, id)
);
REVOKE ALL ON mint.org_invitations FROM PUBLIC;
GRANT SELECT, INSERT ON mint.org_invitations TO mint_control;
GRANT SELECT (instance_id, token_hash, email, org_id, expires_at, created_by, signup_id),
      UPDATE (signup_id) ON mint.org_invitations TO mint_staff_owner;
GRANT UPDATE (decided_at, decided_by, org_id) ON mint.signup_requests TO mint_staff_owner;
GRANT SELECT (id) ON mint.signup_requests TO mint_staff_owner;

CREATE FUNCTION mint.staff_claim_invitation(p_instance text, p_id uuid, p_email text,
    p_name text, p_sealed bytea, p_hash text, p_job uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mint, pg_temp AS $$
DECLARE
    target_org text;
    inviter text;
BEGIN
    SELECT i.org_id,i.created_by INTO target_org,inviter FROM mint.org_invitations i
    JOIN mint.orgs o ON i.instance_id=o.instance_id AND i.org_id=o.org_id
    WHERE i.instance_id=p_instance AND i.token_hash=p_hash AND i.email=p_email
      AND i.signup_id IS NULL AND i.expires_at > clock_timestamp() AND o.status='active'
    FOR UPDATE OF i;
    IF NOT FOUND THEN RETURN false; END IF;
    IF NOT mint.staff_signup_request(p_instance,p_id,p_email,p_name,p_sealed)
        THEN RETURN false; END IF;
    UPDATE mint.org_invitations SET signup_id=p_id
        WHERE instance_id=p_instance AND token_hash=p_hash;
    UPDATE mint.signup_requests SET decided_at=now(),decided_by=inviter,org_id=target_org
        WHERE instance_id=p_instance AND id=p_id;
    INSERT INTO mint.jobs(id,instance_id,kind,target_ref,idempotency_key)
        VALUES(p_job,p_instance,'staff_signup',p_id::text,'staff_signup:' || p_id::text);
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION mint.staff_claim_invitation(text,uuid,text,text,bytea,text,uuid)
    FROM PUBLIC;
GRANT CREATE ON SCHEMA mint TO mint_staff_owner;
DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('GRANT mint_staff_owner TO %I WITH SET TRUE',current_user);
    END IF;
END $$;
ALTER FUNCTION mint.staff_claim_invitation(text,uuid,text,text,bytea,text,uuid)
    OWNER TO mint_staff_owner;
REVOKE CREATE ON SCHEMA mint FROM mint_staff_owner;
DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('REVOKE SET OPTION FOR mint_staff_owner FROM %I',current_user);
    END IF;
END $$;
GRANT EXECUTE ON FUNCTION mint.staff_claim_invitation(text,uuid,text,text,bytea,text,uuid)
    TO mint_staff;
