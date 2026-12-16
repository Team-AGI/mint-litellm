-- 설치 유형은 단말의 보고다. 관리 자격 검증과 적용 정책 대조 결과를 별도로 둔다.
ALTER TABLE mint.endpoint_installs
    ADD COLUMN device_challenge text,
    ADD COLUMN verified_device text,
    ADD COLUMN verified_at timestamptz,
    ADD COLUMN policy_match boolean,
    ADD COLUMN install_failure text CHECK (install_failure IN
        ('certificate', 'permission', 'policy', 'connection', 'credential', 'report', 'install'));

GRANT UPDATE (device_challenge, verified_device, verified_at, policy_match, install_failure)
    ON mint.endpoint_installs TO mint_plugin;
