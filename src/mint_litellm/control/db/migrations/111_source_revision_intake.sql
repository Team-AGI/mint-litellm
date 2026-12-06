-- 단말·직원 신청 함수: 승인된 로컬 서버에 같은 출처의 다른 판본을 신청하면 판 갱신
-- 신청으로 받는다(revision_of에 운영 판을 승인한 신청을 적는다).

GRANT INSERT (revision_of) ON mint.intakes TO mint_endpoint_owner, mint_staff_owner;

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('GRANT mint_endpoint_owner TO %I WITH SET TRUE',current_user);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION mint.endpoint_submit_intake(p_key_token text, p_request_id uuid, p_payload jsonb)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mint, pg_temp AS $$
DECLARE
    k mint.endpoint_installs;
    matches integer;
    iid text; uid text; org text;
    sid text := p_payload->>'server_id';
    pack jsonb;
    previous mint.intakes;
    server mint.servers;
    base uuid;
    request_hash text;
    today date := (clock_timestamp() AT TIME ZONE 'UTC')::date;
    user_today integer; org_today integer; running integer;
BEGIN
    IF p_key_token IS NULL OR p_request_id IS NULL OR NOT mint.endpoint_payload_valid(p_payload)
    THEN RAISE EXCEPTION 'MINT-INVALID: invalid intake input' USING ERRCODE = 'check_violation'; END IF;
    request_hash := encode(sha256(convert_to(p_payload::text, 'UTF8')), 'hex');

    SELECT count(*) INTO matches FROM mint.endpoint_installs WHERE key_token = p_key_token;
    IF matches <> 1 THEN
        RAISE EXCEPTION 'MINT-KEY: key not accepted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- 잠가 읽어 폐기와 겹치지 않게 하고, 폐기·만료를 이 트랜잭션에서 다시 확인한다.
    SELECT * INTO k FROM mint.endpoint_installs WHERE key_token = p_key_token FOR SHARE;
    IF NOT FOUND OR k.revoked_at IS NOT NULL
       OR (k.expires_at IS NOT NULL AND k.expires_at <= clock_timestamp()) THEN
        RAISE EXCEPTION 'MINT-KEY: key not accepted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    iid := k.instance_id; uid := k.user_id;

    -- 같은 제출의 재전송만 재사용하며 다른 사용자의 신청을 알려 주지 않는다.
    PERFORM pg_advisory_xact_lock(hashtextextended(iid || ':endpoint-intake:' || p_request_id, 0));
    SELECT * INTO previous FROM mint.intakes WHERE id = p_request_id;
    IF FOUND THEN
        IF previous.instance_id = iid AND previous.requested_by = uid AND previous.source = 'endpoint'
           AND previous.staff_request_sha256 = request_hash THEN RETURN previous.id; END IF;
        RAISE EXCEPTION 'MINT-CONFLICT: request identifier reused' USING ERRCODE = 'unique_violation';
    END IF;

    org := mint.endpoint_org(iid, k.team_id, uid);
    IF org IS NULL THEN
        RAISE EXCEPTION 'MINT-KEY: no active organization' USING ERRCODE = 'insufficient_privilege';
    END IF;
    PERFORM 1 FROM mint.orgs WHERE instance_id = iid AND org_id = org AND status = 'active' FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'MINT-KEY: no active organization' USING ERRCODE = 'insufficient_privilege';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(iid || ':endpoint-server:' || sid, 0));
    SELECT * INTO server FROM mint.servers WHERE instance_id = iid AND server_id = sid FOR SHARE;
    IF FOUND THEN
        IF server.identity_kind = 'stdio' AND server.status = 'approved' THEN
            base := mint.revision_base(iid, sid, p_payload->'spec');
        END IF;
        IF server.identity_kind <> 'stdio'
           OR (server.status NOT IN ('pending', 'awaiting_approval', 'rejected') AND base IS NULL) THEN
            RAISE EXCEPTION 'MINT-CONFLICT: server already registered' USING ERRCODE = 'unique_violation';
        END IF;
        IF EXISTS (SELECT 1 FROM mint.intakes WHERE instance_id = iid AND server_id = sid
                   AND status <> 'decided') THEN
            RAISE EXCEPTION 'MINT-CONFLICT: server request in progress' USING ERRCODE = 'unique_violation';
        END IF;
    END IF;

    -- 한도: 조직·사용자 순으로 잠가 집계와 증가를 한 번에 한다.
    PERFORM pg_advisory_xact_lock(hashtextextended(iid || ':endpoint-quota-org:' || org, 0));
    PERFORM pg_advisory_xact_lock(hashtextextended(iid || ':endpoint-quota-user:' || uid, 0));
    SELECT coalesce(sum(q.count) FILTER (WHERE q.user_id = uid), 0),
           coalesce(sum(q.count) FILTER (WHERE q.org_id = org), 0)
      INTO user_today, org_today FROM mint.endpoint_intake_quota q
      WHERE q.instance_id = iid AND q.day = today AND (q.user_id = uid OR q.org_id = org);
    SELECT count(*) INTO running FROM mint.intakes WHERE instance_id = iid AND requested_by = uid
      AND source = 'endpoint' AND status IN ('received', 'checking');
    IF user_today >= 20 OR org_today >= 100 OR running >= 3 THEN
        RAISE EXCEPTION 'MINT-QUOTA: intake limit reached' USING ERRCODE = 'MT429';
    END IF;
    INSERT INTO mint.endpoint_intake_quota(instance_id, org_id, user_id, day, count)
        VALUES (iid, org, uid, today, 1)
        ON CONFLICT (instance_id, org_id, user_id, day)
        DO UPDATE SET count = mint.endpoint_intake_quota.count + 1;

    IF server.id IS NULL THEN
        INSERT INTO mint.servers(id, instance_id, server_id, status, transport, auth_type,
          identity_kind, registered_by)
          VALUES (gen_random_uuid(), iid, sid, 'pending', 'stdio', 'none', 'stdio', uid);
    END IF;
    -- 신청 명세는 평평한 한 객체이다: 패키지 명세(index·name·version·extras·command·argv)와
    -- 선언 권한(file_access·network·allowed_hosts·env_names), 단말이 본 참고 도구 목록.
    pack := (p_payload->'spec') || jsonb_build_object(
        'file_access', coalesce(p_payload->'file_access', '[]'::jsonb),
        'network', p_payload->>'network',
        'allowed_hosts', coalesce(p_payload->'allowed_hosts', '[]'::jsonb),
        'env_names', coalesce(p_payload->'env_names', '[]'::jsonb),
        'env', coalesce(p_payload->'env', '{}'::jsonb),
        'observed_tools', coalesce(p_payload->'observed_tools', '[]'::jsonb));
    INSERT INTO mint.intakes(id, instance_id, org_id, server_id, source, purpose, data_grade,
      allowed_resources, provider, owner_user_id, readiness, data_return_terms, requested_by,
      staff_request_sha256, endpoint_key_token, revision_of)
      VALUES (p_request_id, iid, org, sid, 'endpoint', btrim(p_payload->>'purpose'),
      p_payload->>'data_grade', coalesce(p_payload->'resources', '[]'::jsonb), 'pypi', uid,
      jsonb_build_object('credential_notice', '자격 증명이 바뀌면 관리자에게 알립니다',
        'revocation_record', '철회는 MINT 기록으로 남깁니다', 'audit_access_days', 90),
      '사용을 끝내면 단말에서 서버를 제거합니다', uid, request_hash, p_key_token, base);
    INSERT INTO mint.deployment_contracts(id, instance_id, server_id, canonical_text, sha256,
      url, url_sha256, transport, auth_type, proposed_by, identity_kind, pack_spec)
      VALUES (p_request_id, iid, sid, pack::text, encode(sha256(convert_to(pack::text, 'UTF8')), 'hex'),
      NULL, NULL, 'stdio', 'none', uid, 'stdio', pack);
    INSERT INTO mint.jobs(id, instance_id, kind, target_ref, idempotency_key)
      VALUES (gen_random_uuid(), iid, 'intake_run', p_request_id::text || '/endpoint',
      'intake_run:' || p_request_id || ':1');
    INSERT INTO mint.events(event_id, instance_id, kind, source_key, actor, payload)
      SELECT s.e, iid, 'intake_received', s.k, uid,
             jsonb_build_object('intake_id', p_request_id, 'server_id', sid, 'source', 'endpoint',
                                'requested_by', uid)
             || CASE WHEN base IS NULL THEN '{}'::jsonb
                ELSE jsonb_build_object('revision_of', base) END
      FROM (SELECT gen_random_uuid() AS e,
                   'intake:' || p_request_id || ':1:intake_received' AS k) s
      WHERE mint.claim_event_key(iid, s.k, s.e);
    RETURN p_request_id;
END $$;

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('REVOKE SET OPTION FOR mint_endpoint_owner FROM %I',current_user);
    END IF;
END $$;

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('GRANT mint_staff_owner TO %I WITH SET TRUE',current_user);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION mint.staff_submit_local_intake(p_id uuid, p_payload jsonb)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, mint, pg_temp AS $$
DECLARE
    s mint.console_sessions := mint.staff_active_session();
    iid text := mint.staff_instance();
    uid text := mint.staff_user();
    sid text := p_payload->>'server_id';
    orgs text[];
    org text;
    previous mint.intakes;
    server mint.servers;
    base uuid;
    pack jsonb;
    running integer;
    request_hash text := encode(sha256(convert_to(p_payload::text, 'UTF8')), 'hex');
BEGIN
    IF s.last_verified_at <= clock_timestamp() - make_interval(secs =>
        coalesce(nullif(current_setting('mint.staff_verify_window_seconds', true), '')::int, 600))
    THEN RAISE EXCEPTION 'staff session needs verification' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_id IS NULL OR NOT mint.endpoint_payload_valid(p_payload)
    THEN RAISE EXCEPTION 'invalid intake input' USING ERRCODE = 'check_violation'; END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(iid || ':staff-intake:' || p_id, 0));
    SELECT * INTO previous FROM mint.intakes
      WHERE instance_id = iid AND id = p_id AND requested_by = uid AND source = 'endpoint';
    IF FOUND THEN
        IF previous.staff_request_sha256 IS DISTINCT FROM request_hash THEN
            RAISE EXCEPTION 'request identifier reused with different input'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN previous.id;
    END IF;
    SELECT array_agg(org_id ORDER BY org_id) INTO orgs FROM mint.org_bindings
      WHERE instance_id = iid AND subject_type = 'user' AND subject_id = uid;
    IF orgs IS NULL THEN
        SELECT array_agg(DISTINCT org_id ORDER BY org_id) INTO orgs FROM mint.org_bindings
          WHERE instance_id = iid AND subject_type = 'team'
          AND subject_id IN (SELECT jsonb_array_elements_text(s.team_ids));
    END IF;
    IF orgs IS NULL THEN
        SELECT ARRAY[default_org_id::text] INTO orgs FROM mint.settings WHERE instance_id = iid;
    END IF;
    IF cardinality(orgs) IS DISTINCT FROM 1 OR orgs[1] IS NULL THEN
        RAISE EXCEPTION 'one active organization is required' USING ERRCODE = 'insufficient_privilege';
    END IF;
    org := orgs[1];
    PERFORM 1 FROM mint.orgs WHERE instance_id = iid AND org_id = org AND status = 'active' FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'inactive organization' USING ERRCODE = 'insufficient_privilege'; END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(iid || ':endpoint-server:' || sid, 0));
    SELECT * INTO server FROM mint.servers WHERE instance_id = iid AND server_id = sid FOR SHARE;
    IF FOUND THEN
        IF server.identity_kind = 'stdio' AND server.status = 'approved' THEN
            base := mint.revision_base(iid, sid, p_payload->'spec');
        END IF;
        IF server.identity_kind <> 'stdio'
           OR (server.status NOT IN ('pending', 'awaiting_approval', 'rejected') AND base IS NULL)
           OR EXISTS (SELECT 1 FROM mint.intakes WHERE instance_id = iid AND server_id = sid
                      AND status <> 'decided')
        THEN RAISE EXCEPTION 'server cannot accept this introduction request'
            USING ERRCODE = 'unique_violation'; END IF;
    END IF;
    SELECT count(*) INTO running FROM mint.intakes WHERE instance_id = iid AND requested_by = uid
      AND source IN ('staff', 'endpoint') AND status IN ('received', 'checking');
    IF running >= 3 THEN
        RAISE EXCEPTION 'MINT-QUOTA: intake limit reached' USING ERRCODE = 'check_violation';
    END IF;

    IF server.id IS NULL THEN
        INSERT INTO mint.servers(id, instance_id, server_id, status, transport, auth_type,
          identity_kind, registered_by)
          VALUES (gen_random_uuid(), iid, sid, 'pending', 'stdio', 'none', 'stdio', uid);
    END IF;
    pack := (p_payload->'spec') || jsonb_build_object(
        'file_access', coalesce(p_payload->'file_access', '[]'::jsonb),
        'network', p_payload->>'network',
        'allowed_hosts', coalesce(p_payload->'allowed_hosts', '[]'::jsonb),
        'env_names', coalesce(p_payload->'env_names', '[]'::jsonb),
        'env', coalesce(p_payload->'env', '{}'::jsonb),
        'observed_tools', coalesce(p_payload->'observed_tools', '[]'::jsonb));
    INSERT INTO mint.intakes(id, instance_id, org_id, server_id, source, purpose, data_grade,
      allowed_resources, provider, owner_user_id, readiness, data_return_terms, requested_by,
      staff_request_sha256, revision_of)
      VALUES (p_id, iid, org, sid, 'endpoint', btrim(p_payload->>'purpose'),
      p_payload->>'data_grade', coalesce(p_payload->'resources', '[]'::jsonb),
      p_payload->'spec'->>'index', uid,
      jsonb_build_object('credential_notice', '자격 증명이 바뀌면 관리자에게 알립니다',
        'revocation_record', '철회는 MINT 기록으로 남깁니다', 'audit_access_days', 90),
      '사용을 끝내면 단말에서 서버를 제거합니다', uid, request_hash, base);
    INSERT INTO mint.deployment_contracts(id, instance_id, server_id, canonical_text, sha256,
      url, url_sha256, transport, auth_type, proposed_by, identity_kind, pack_spec)
      VALUES (p_id, iid, sid, pack::text, encode(sha256(convert_to(pack::text, 'UTF8')), 'hex'),
      NULL, NULL, 'stdio', 'none', uid, 'stdio', pack);
    INSERT INTO mint.jobs(id, instance_id, kind, target_ref, idempotency_key)
      VALUES (gen_random_uuid(), iid, 'intake_run', p_id::text || '/endpoint',
      'intake_run:' || p_id || ':1');
    PERFORM mint.staff_event('intake_received', 'intake', p_id::text, 1, uid,
      jsonb_build_object('intake_id', p_id, 'server_id', sid, 'source', 'endpoint',
                         'requested_by', uid));
    RETURN p_id;
END $$;

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('REVOKE SET OPTION FOR mint_staff_owner FROM %I',current_user);
    END IF;
END $$;
