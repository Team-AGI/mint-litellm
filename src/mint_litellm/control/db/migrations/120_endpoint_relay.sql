-- 설치 키로만 복호화할 수 있는 MCP 전용 자격. 이전 설치의 키 해시는 유지한다.
ALTER TABLE mint.endpoint_installs ADD COLUMN mcp_key_sealed bytea;
