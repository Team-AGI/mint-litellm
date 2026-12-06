-- 판 갱신: 이미 승인된 로컬 서버에 같은 출처(색인·이름·저장소)의 다른 판본을 신청하면
-- 거절하지 않고 그 서버의 판 갱신 신청으로 받는다(서버 이름과 승인·사용 범위를 잇는다).
-- 신청 행의 revision_of는 지금 운영 중인 판을 승인한 신청이다.

ALTER TABLE mint.intakes ADD COLUMN revision_of uuid;
CREATE INDEX intakes_revision_of ON mint.intakes (instance_id, revision_of)
    WHERE revision_of IS NOT NULL;

-- 승인된 로컬 서버의 운영 판(승인 상태인 배포 계약)과 같은 출처의 다른 판본이면 그 서버를 가장
-- 최근에 승인한 신청을 돌려준다(되돌린 판은 신청 없이 계약만 다시 승인되므로 계약 기준으로 본다).
CREATE FUNCTION mint.revision_base(p_instance text, p_server text, p_spec jsonb)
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
      AND d.pack_spec->>'version' IS DISTINCT FROM p_spec->>'version'
    ORDER BY d.version DESC, d.id DESC LIMIT 1;
$$;
