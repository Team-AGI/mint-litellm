-- 실행 정보를 아직 모르는 신청에는 원본 주소와 확인된 커밋만 받는다.
-- 지문·출처를 고정하는 기존 실행 명세 검증과 선언 권한 검증은 그대로 둔다.
DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('GRANT mint_endpoint_owner TO %I WITH SET TRUE',current_user);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION mint.endpoint_payload_valid(p jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, mint, pg_temp AS $$
DECLARE spec jsonb; e jsonb; net text;
BEGIN
    IF jsonb_typeof(p) IS DISTINCT FROM 'object' OR octet_length(p::text) > 262144 THEN RETURN false; END IF;
    IF coalesce(p->>'server_id', '') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' THEN RETURN false; END IF;
    IF jsonb_typeof(p->'purpose') IS DISTINCT FROM 'string'
       OR length(btrim(p->>'purpose')) NOT BETWEEN 1 AND 256 THEN RETURN false; END IF;
    IF coalesce(p->>'data_grade', '') NOT IN ('public', 'internal', 'confidential', 'restricted')
    THEN RETURN false; END IF;
    IF p ? 'resources' AND (jsonb_typeof(p->'resources') IS DISTINCT FROM 'array'
       OR length(p->>'resources') > 4000) THEN RETURN false; END IF;
    spec := p->'spec';
    IF spec ? 'source_url' AND (
       jsonb_typeof(spec->'source_url') <> 'string' OR length(spec->>'source_url') > 2048
       OR spec->>'source_url' !~* '^https://(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(/[A-Za-z0-9._%-]+)*/?$'
       OR spec->>'source_url' ~ '/\.{1,2}(/|$)') THEN RETURN false; END IF;
    IF spec ? 'subdirectory' AND (
       jsonb_typeof(spec->'subdirectory') <> 'string'
       OR spec->>'subdirectory' !~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
       OR spec->>'subdirectory' ~ '(^|/)\.{1,2}(/|$)') THEN RETURN false; END IF;
    IF spec->>'index' = 'repository' THEN
        IF NOT spec ? 'source_url' OR (spec - ARRAY['index','source_url','version']) <> '{}'::jsonb
           OR (spec ? 'version' AND coalesce(spec->>'version', '') !~ '^[0-9a-f]{40}$')
        THEN RETURN false; END IF;
    ELSE
        IF jsonb_typeof(spec) IS DISTINCT FROM 'object'
           OR coalesce(spec->>'index', '') NOT IN ('pypi', 'git', 'npm')
           OR (spec->>'index' = 'npm' AND coalesce(spec->>'name', '') !~
                '^(@[a-z0-9][a-z0-9._-]{0,100}/)?[a-z0-9][a-z0-9._-]{0,100}$')
           OR (spec->>'index' <> 'npm' AND coalesce(spec->>'name', '') !~
                '^[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$')
           OR coalesce(spec->>'version', '') !~ '^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,63}$'
           OR coalesce(spec->>'command', '') !~ '^[A-Za-z0-9_][A-Za-z0-9._:-]{0,127}$'
        THEN RETURN false; END IF;
        -- git 출처는 코드 호스트의 저장소 주소와 40자 커밋으로 고정한 것만 받는다.
        IF spec->>'index' = 'git' AND (
           coalesce(spec->>'git', '') !~
             '^https://(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$'
           OR spec->>'version' !~ '^[0-9a-f]{40}$') THEN RETURN false; END IF;
        -- npm 출처는 정확한 판본과 레지스트리 무결성 해시로 고정한다. 저장소 주소·커밋은 선택이다.
        IF spec->>'index' = 'npm' AND (
           spec->>'version' !~ '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
           OR coalesce(spec->>'integrity', '') !~ '^sha512-[A-Za-z0-9+/]{86}==$'
           OR (spec ? 'git' AND coalesce(spec->>'git', '') !~
             '^https://(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$')
           OR (spec ? 'commit' AND coalesce(spec->>'commit', '') !~ '^[0-9a-f]{40}$'))
        THEN RETURN false; END IF;
        IF spec->>'index' <> 'npm' AND (spec ? 'integrity' OR spec ? 'commit') THEN RETURN false; END IF;
    END IF;
    IF spec ? 'extras' THEN
        IF jsonb_typeof(spec->'extras') IS DISTINCT FROM 'array' OR jsonb_array_length(spec->'extras') > 16
        THEN RETURN false; END IF;
        FOR e IN SELECT * FROM jsonb_array_elements(spec->'extras') LOOP
            IF jsonb_typeof(e) <> 'string' OR (e #>> '{}') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
            THEN RETURN false; END IF;
        END LOOP;
    END IF;
    IF spec ? 'argv' THEN
        IF jsonb_typeof(spec->'argv') IS DISTINCT FROM 'array' OR jsonb_array_length(spec->'argv') > 64
        THEN RETURN false; END IF;
        FOR e IN SELECT * FROM jsonb_array_elements(spec->'argv') LOOP
            IF jsonb_typeof(e) <> 'string' OR length(e #>> '{}') > 4096
            THEN RETURN false; END IF;
        END LOOP;
    END IF;
    IF p ? 'file_access' THEN
        IF jsonb_typeof(p->'file_access') IS DISTINCT FROM 'array' OR jsonb_array_length(p->'file_access') > 64
        THEN RETURN false; END IF;
        FOR e IN SELECT * FROM jsonb_array_elements(p->'file_access') LOOP
            IF jsonb_typeof(e) <> 'object' OR jsonb_typeof(e->'path') IS DISTINCT FROM 'string'
               OR length(e->>'path') NOT BETWEEN 1 AND 1024
               OR coalesce(e->>'mode', 'ro') NOT IN ('ro', 'rw') THEN RETURN false; END IF;
        END LOOP;
    END IF;
    net := p->>'network';
    IF net IS NOT NULL AND net NOT IN ('none', 'hosts') THEN RETURN false; END IF;
    IF p ? 'allowed_hosts' AND (jsonb_typeof(p->'allowed_hosts') IS DISTINCT FROM 'array'
       OR jsonb_array_length(p->'allowed_hosts') > 64) THEN RETURN false; END IF;
    IF (net IS NOT DISTINCT FROM 'hosts') <> (coalesce(jsonb_array_length(p->'allowed_hosts'), 0) > 0) THEN RETURN false; END IF;
    FOR e IN SELECT * FROM jsonb_array_elements(coalesce(p->'allowed_hosts', '[]')) LOOP
        IF jsonb_typeof(e) <> 'string' OR length(e #>> '{}') NOT BETWEEN 1 AND 255
        THEN RETURN false; END IF;
    END LOOP;
    IF p ? 'env_names' THEN
        IF jsonb_typeof(p->'env_names') IS DISTINCT FROM 'array' OR jsonb_array_length(p->'env_names') > 64
        THEN RETURN false; END IF;
        FOR e IN SELECT * FROM jsonb_array_elements(p->'env_names') LOOP
            IF jsonb_typeof(e) <> 'string' OR (e #>> '{}') !~ '^[A-Za-z_][A-Za-z0-9_]{0,127}$'
            THEN RETURN false; END IF;
        END LOOP;
    END IF;
    IF p ? 'observed_tools' AND (jsonb_typeof(p->'observed_tools') IS DISTINCT FROM 'array'
       OR jsonb_array_length(p->'observed_tools') > 200) THEN RETURN false; END IF;
    IF p ? 'env' AND NOT mint.endpoint_env_valid(p->'env', p->'file_access') THEN RETURN false; END IF;
    RETURN true;
END $$;

REVOKE ALL ON FUNCTION mint.endpoint_payload_valid(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mint.endpoint_payload_valid(jsonb) TO mint_staff_owner;

DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        EXECUTE format('REVOKE SET OPTION FOR mint_endpoint_owner FROM %I',current_user);
    END IF;
END $$;

-- 다른 하위 서버의 계약을 운영 판으로 잇지 않는다.
CREATE OR REPLACE FUNCTION mint.revision_base(p_instance text, p_server text, p_spec jsonb)
RETURNS uuid LANGUAGE sql STABLE SET search_path = pg_catalog, mint, pg_temp AS $$
    SELECT (SELECT i.id FROM mint.intakes i WHERE i.instance_id = p_instance
              AND i.server_id = p_server AND i.status = 'decided'
              AND i.decision IN ('approved', 'exception')
            ORDER BY i.decided_at DESC, i.id DESC LIMIT 1)
    FROM mint.deployment_contracts d
    WHERE d.instance_id = p_instance AND d.server_id = p_server AND d.status = 'approved'
      AND d.identity_kind = 'stdio' AND jsonb_typeof(p_spec) = 'object'
      AND d.pack_spec->>'index' IS NOT DISTINCT FROM p_spec->>'index'
      AND d.pack_spec->>'name' IS NOT DISTINCT FROM p_spec->>'name'
      AND (p_spec->>'index' IS DISTINCT FROM 'git'
           OR d.pack_spec->>'git' IS NOT DISTINCT FROM p_spec->>'git')
      AND d.pack_spec->>'branch' IS NOT DISTINCT FROM p_spec->>'branch'
      AND d.pack_spec->>'subdirectory' IS NOT DISTINCT FROM p_spec->>'subdirectory'
      AND d.pack_spec->>'version' IS DISTINCT FROM p_spec->>'version'
    ORDER BY d.version DESC, d.id DESC LIMIT 1;
$$;

REVOKE ALL ON FUNCTION mint.revision_base(text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mint.revision_base(text, text, jsonb)
    TO mint_endpoint_owner, mint_staff_owner;
