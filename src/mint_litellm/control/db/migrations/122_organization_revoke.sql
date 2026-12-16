-- 조직 범위 표의 중지만 별도로 식별한다. 재개할 때 다른 거부를 풀지 않는다.
CREATE TABLE mint.org_suspensions (
    denial_id uuid PRIMARY KEY REFERENCES mint.denials(id)
);
REVOKE ALL ON mint.org_suspensions FROM PUBLIC;
GRANT SELECT, INSERT ON mint.org_suspensions TO mint_control;

CREATE OR REPLACE FUNCTION mint.endpoint_record_delivery(p_instance text, p_key_token text, p_stage text,
                                              p_servers text[], p_versions jsonb DEFAULT NULL,
                                              p_reasons jsonb DEFAULT NULL)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, mint, pg_temp AS $$
DECLARE k mint.endpoint_installs; n integer;
BEGIN
    IF p_stage NOT IN ('device_received', 'started', 'start_failed', 'discovered',
                       'first_response') THEN
        RAISE EXCEPTION 'unknown delivery stage' USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO k FROM mint.endpoint_installs i
      WHERE i.instance_id = p_instance AND i.key_token = p_key_token AND i.revoked_at IS NULL;
    IF NOT FOUND THEN RETURN 0; END IF;
    INSERT INTO mint.delivery_receipts (instance_id, intake_id, decision_version, stage, target,
                                        reason)
    SELECT DISTINCT r.instance_id, r.intake_id, r.decision_version, p_stage, p_key_token,
           left(p_reasons->>a.server_id, 80)
    FROM mint.approvals a
    JOIN mint.delivery_receipts r ON r.instance_id = a.instance_id AND r.stage = 'approved'
      AND r.intake_id::text = a.basis->>'intake_id'
    WHERE a.instance_id = p_instance AND a.status = 'active' AND a.valid_until > now()
      AND a.server_id = ANY (p_servers)
      AND ((a.scope_type = 'key' AND a.scope_id IN (p_key_token, k.mcp_key_token))
        OR (a.scope_type = 'user' AND a.scope_id = k.user_id)
        OR (a.scope_type = 'team' AND a.scope_id = k.team_id)
        OR (a.scope_type = 'org' AND a.scope_id = a.org_id))
      AND a.org_id = coalesce(mint.subject_org(p_instance,k.team_id,k.user_id),
                              CASE WHEN a.scope_type <> 'org' THEN a.org_id END)
      AND EXISTS (SELECT 1 FROM mint.orgs o WHERE o.instance_id = p_instance
                  AND o.org_id = a.org_id AND o.status = 'active')
      AND NOT EXISTS (SELECT 1 FROM mint.denials d WHERE d.instance_id = p_instance
                      AND d.scope_type = 'org' AND d.scope_id = a.org_id
                      AND (d.server_id IS NULL OR d.server_id = a.server_id)
                      AND d.lifted_at IS NULL AND d.tools IS NULL)
      AND r.decision_version = COALESCE((p_versions->>a.server_id)::bigint,
        (SELECT max(r2.decision_version) FROM mint.delivery_receipts r2
          WHERE r2.instance_id = r.instance_id AND r2.intake_id = r.intake_id
            AND r2.stage = 'approved'))
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;
REVOKE ALL ON FUNCTION mint.endpoint_record_delivery(text,text,text,text[],jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mint.endpoint_record_delivery(text,text,text,text[],jsonb,jsonb)
    TO mint_plugin;

CREATE OR REPLACE FUNCTION mint.endpoint_decision_versions(p_instance text, p_key_token text, p_servers text[])
RETURNS TABLE (server_id text, decision_version bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, mint, pg_temp AS $$
DECLARE k mint.endpoint_installs;
BEGIN
    SELECT * INTO k FROM mint.endpoint_installs i
      WHERE i.instance_id = p_instance AND i.key_token = p_key_token AND i.revoked_at IS NULL;
    IF NOT FOUND THEN RETURN; END IF;
    RETURN QUERY
    SELECT a.server_id::text, max(r.decision_version)
    FROM mint.approvals a
    JOIN mint.delivery_receipts r ON r.instance_id = a.instance_id AND r.stage = 'approved'
      AND r.intake_id::text = a.basis->>'intake_id'
    WHERE a.instance_id = p_instance AND a.status = 'active' AND a.valid_until > now()
      AND a.server_id = ANY (p_servers)
      AND ((a.scope_type = 'key' AND a.scope_id IN (p_key_token, k.mcp_key_token))
        OR (a.scope_type = 'user' AND a.scope_id = k.user_id)
        OR (a.scope_type = 'team' AND a.scope_id = k.team_id)
        OR (a.scope_type = 'org' AND a.scope_id = a.org_id))
      AND a.org_id = coalesce(mint.subject_org(p_instance,k.team_id,k.user_id),
                              CASE WHEN a.scope_type <> 'org' THEN a.org_id END)
      AND EXISTS (SELECT 1 FROM mint.orgs o WHERE o.instance_id = p_instance
                  AND o.org_id = a.org_id AND o.status = 'active')
      AND NOT EXISTS (SELECT 1 FROM mint.denials d WHERE d.instance_id = p_instance
                      AND d.scope_type = 'org' AND d.scope_id = a.org_id
                      AND (d.server_id IS NULL OR d.server_id = a.server_id)
                      AND d.lifted_at IS NULL AND d.tools IS NULL)
    GROUP BY a.server_id;
END $$;
REVOKE ALL ON FUNCTION mint.endpoint_decision_versions(text,text,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mint.endpoint_decision_versions(text,text,text[]) TO mint_plugin;

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('GRANT mint_endpoint_owner TO %I WITH SET TRUE',current_user);
    END IF;
END $$;

GRANT EXECUTE ON FUNCTION mint.subject_org(text,text,text) TO mint_endpoint_owner;

CREATE OR REPLACE FUNCTION mint.endpoint_org(p_instance text, p_team text, p_user text)
RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, mint, pg_temp AS $$
    SELECT o.org_id FROM mint.orgs o WHERE o.instance_id = p_instance AND o.status = 'active'
        AND o.org_id = mint.subject_org(p_instance,p_team,p_user)
$$;
REVOKE ALL ON FUNCTION mint.endpoint_org(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mint.endpoint_org(text,text,text) TO mint_endpoint_owner;

CREATE OR REPLACE FUNCTION mint.endpoint_open_access_request(
    p_key_token text, p_id uuid, p_server text, p_tool text, p_reason text, p_note text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, mint, pg_temp AS $$
DECLARE
    who record;
    v_tool text := nullif(btrim(p_tool), '');
    v_team text;
    v_reason text := p_reason;
    existing uuid;
BEGIN
    SELECT * INTO who FROM mint.endpoint_key_user(p_key_token);
    IF v_reason IS NULL THEN
        SELECT team_id INTO v_team FROM mint.endpoint_installs WHERE key_token = p_key_token;
        v_reason := CASE WHEN EXISTS (
            SELECT 1 FROM mint.denials d
             WHERE d.instance_id = who.iid AND d.lifted_at IS NULL
               AND (d.server_id IS NULL OR d.server_id = p_server)
               AND (d.tools IS NULL OR v_tool IS NULL OR v_tool = ANY (d.tools))
               AND (d.org_id IS NULL OR d.org_id = mint.subject_org(who.iid,v_team,who.uid))
               AND ((d.scope_type = 'user' AND d.scope_id = who.uid)
                    OR (d.scope_type = 'team' AND d.scope_id = v_team)
                    OR (d.scope_type = 'org' AND d.scope_id = mint.subject_org(who.iid,v_team,who.uid))
                    OR d.scope_type = 'server'))
          THEN 'DENIED' ELSE 'APPROVAL_ABSENT' END;
    END IF;
    IF p_id IS NULL OR p_server IS NULL OR v_reason !~ '^[A-Z][A-Z_]{2,63}$'
       OR length(coalesce(p_note, '')) > 500 OR length(coalesce(v_tool, 'x')) > 256 THEN
        RAISE EXCEPTION 'MINT-INVALID: invalid access request' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM mint.servers WHERE instance_id = who.iid AND server_id = p_server)
    THEN
        RAISE EXCEPTION 'MINT-NOTFOUND: no such server' USING ERRCODE = 'no_data_found';
    END IF;
    SELECT id INTO existing FROM mint.access_requests
     WHERE instance_id = who.iid AND requested_by = who.uid AND server_id = p_server
       AND coalesce(access_requests.tool, '') = coalesce(v_tool, '') AND status = 'open';
    IF FOUND THEN
        RETURN existing;
    END IF;
    INSERT INTO mint.access_requests (id, instance_id, requested_by, server_id, tool, reason_code, note)
    VALUES (p_id, who.iid, who.uid, p_server, v_tool, v_reason, coalesce(btrim(p_note), ''));
    INSERT INTO mint.events(event_id, instance_id, kind, source_key, actor, payload)
      SELECT s.e, who.iid, 'access_request_opened', s.k, who.uid,
             jsonb_build_object('request_id', p_id, 'server_id', p_server, 'tool', v_tool,
                                'reason_code', v_reason, 'source', 'endpoint')
      FROM (SELECT gen_random_uuid() AS e,
                   'access_request:' || p_id || ':1:access_request_opened' AS k) s
      WHERE mint.claim_event_key(who.iid, s.k, s.e);
    RETURN p_id;
END $$;
REVOKE ALL ON FUNCTION mint.endpoint_open_access_request(text,uuid,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mint.endpoint_open_access_request(text,uuid,text,text,text,text)
    TO mint_plugin;

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('REVOKE SET OPTION FOR mint_endpoint_owner FROM %I',current_user);
    END IF;
END $$;
