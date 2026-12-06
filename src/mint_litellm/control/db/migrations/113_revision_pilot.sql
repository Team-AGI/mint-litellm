-- 판 갱신 선적용: 검사를 마친 판 갱신 신청을 정한 사용자에게만 먼저 적용한다. 그 사용자의 PC는
-- 후보 판을 받고(endpoint_scope), 판정은 그 사용자에게만 후보 계약을 승인본으로 본다. 끝 시각이
-- 지나거나 채택·거부하면 운영 판으로 돌아간다. 서버당 하나.
ALTER TABLE mint.servers
    ADD COLUMN exec_pilot_sha256 text
        CHECK (exec_pilot_sha256 IS NULL OR exec_pilot_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN exec_pilot_contract jsonb,
    ADD COLUMN exec_pilot_until timestamptz,
    ADD COLUMN exec_pilot_users text[] NOT NULL DEFAULT '{}',
    ADD COLUMN exec_pilot_intake uuid;

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('GRANT mint_endpoint_owner TO %I WITH SET TRUE',current_user);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION mint.endpoint_scope(p_instance text, p_key_token text)
RETURNS TABLE(server_id text, pack_sha256 text, pack_manifest jsonb, exec_contract jsonb,
              permit_until timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, mint, pg_temp AS $$
#variable_conflict use_column
DECLARE
    k mint.endpoint_installs;
    org text;
    hours integer := 24;
    setting text := nullif(current_setting('mint.endpoint_permit_hours', true), '');
BEGIN
    SELECT * INTO k FROM mint.endpoint_installs i
      WHERE i.instance_id = p_instance AND i.key_token = p_key_token;
    IF NOT FOUND OR k.revoked_at IS NOT NULL
       OR (k.expires_at IS NOT NULL AND k.expires_at <= clock_timestamp()) THEN RETURN; END IF;
    org := mint.endpoint_org(p_instance, k.team_id, k.user_id);
    IF org IS NULL THEN RETURN; END IF;
    IF setting ~ '^[0-9]{1,4}$' AND setting::integer > 0 THEN hours := setting::integer; END IF;
    RETURN QUERY
    SELECT s.server_id,
           CASE WHEN pc.id IS NOT NULL THEN pc.pack_sha256 ELSE d.pack_sha256 END,
           CASE WHEN pc.id IS NOT NULL THEN pc.pack_manifest ELSE d.pack_manifest END,
           CASE WHEN pc.id IS NOT NULL THEN s.exec_pilot_contract
                ELSE coalesce(d.exec_contract, ev.contract) END,
           least(m.until, now() + make_interval(hours => hours))
    FROM mint.servers s
    LEFT JOIN mint.deployment_contracts d ON d.instance_id = s.instance_id
         AND d.server_id = s.server_id AND d.status = 'approved' AND d.pack_sha256 IS NOT NULL
    -- 선적용 대상 사용자의 PC는 후보 판(판 갱신 신청의 배포 후보)을 받는다(끝 시각까지).
    LEFT JOIN mint.deployment_contracts pc ON pc.instance_id = s.instance_id
         AND pc.id = s.exec_pilot_intake AND pc.status = 'candidate'
         AND s.exec_pilot_contract IS NOT NULL AND s.exec_pilot_until > now()
         AND k.user_id = ANY(s.exec_pilot_users)
    -- 묶음이 없는 로컬 서버(1판 계약)는 등록 사건의 계약을 쓴다.
    LEFT JOIN LATERAL (
        SELECT e.payload -> 'exec_contract' AS contract FROM mint.events e
        WHERE e.instance_id = s.instance_id AND e.kind = 'server_registered'
          AND e.payload ->> 'server_id' = s.server_id
          AND e.payload ->> 'exec_contract_sha256' = s.exec_contract_sha256
        ORDER BY e.inserted_at DESC LIMIT 1) ev ON d.id IS NULL
    CROSS JOIN LATERAL (
        SELECT max(a.valid_until) AS until
        FROM mint.approvals a
        JOIN mint.usage_relations r ON r.id = a.relation_id AND r.instance_id = a.instance_id
        WHERE a.instance_id = p_instance AND a.server_id = s.server_id AND a.org_id = org
          AND a.status = 'active' AND a.recert_held_at IS NULL
          AND a.valid_from <= now() AND now() < a.valid_until AND r.status = 'active'
          AND ((a.scope_type = 'key' AND a.scope_id IN (k.key_token, k.mcp_key_token))
            OR (a.scope_type = 'user' AND a.scope_id = k.user_id)
            OR (a.scope_type = 'team' AND a.scope_id = k.team_id)
            OR (a.scope_type = 'org' AND a.scope_id = org))
    ) m
    WHERE s.instance_id = p_instance AND s.identity_kind = 'stdio' AND s.status = 'approved'
      AND s.exec_contract_sha256 IS NOT NULL AND m.until IS NOT NULL
      AND coalesce(d.exec_contract, ev.contract) IS NOT NULL
      AND NOT EXISTS (
        SELECT 1 FROM mint.denials n
        WHERE n.instance_id = p_instance AND n.lifted_at IS NULL AND n.tools IS NULL
          AND (n.server_id IS NULL OR n.server_id = s.server_id)
          AND (n.org_id IS NULL OR n.org_id = org)
          AND ((n.scope_type = 'key' AND n.scope_id IN (k.key_token, k.mcp_key_token))
            OR (n.scope_type = 'user' AND n.scope_id = k.user_id)
            OR (n.scope_type = 'team' AND n.scope_id = k.team_id)
            OR (n.scope_type = 'org' AND n.scope_id = org)
            OR (n.scope_type = 'server' AND n.scope_id = s.server_id)))
    ORDER BY s.server_id;
END $$;

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('REVOKE SET OPTION FOR mint_endpoint_owner FROM %I',current_user);
    END IF;
END $$;
