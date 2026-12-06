-- 판 갱신 기준 함수는 PC·직원 신청 함수 안에서만 부른다. 기본 실행 권한(PUBLIC)을 거두고
-- 두 신청 함수의 소유 역할에만 준다.
REVOKE ALL ON FUNCTION mint.revision_base(text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mint.revision_base(text, text, jsonb)
    TO mint_endpoint_owner, mint_staff_owner;
