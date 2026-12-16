-- 기존 대상의 전송 위치와 봉인된 토큰을 유지한다.
ALTER TABLE mint.siem_targets
    DROP CONSTRAINT siem_targets_kind_check,
    ADD CONSTRAINT siem_targets_kind_check
        CHECK (kind IN ('syslog', 'cef', 'hec', 'elastic', 'otlp', 'ocsf'));
