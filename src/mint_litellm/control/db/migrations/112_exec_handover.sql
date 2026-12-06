-- 판 갱신 채택·되돌리기 직후 PC가 다음 보고로 새 실행 계약을 받기까지 직전 승인 계약으로 보고한
-- 호출도 유예 시각까지 받는다(전환 구간에 호출이 끊기지 않게). 보통 재등록은 두 값을 비운다.
ALTER TABLE mint.servers
    ADD COLUMN exec_previous_sha256 text
        CHECK (exec_previous_sha256 IS NULL OR exec_previous_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN exec_previous_until timestamptz;
