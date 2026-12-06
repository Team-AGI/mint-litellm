-- 로컬 서버의 단말 도구 목록 관찰을 운영 판으로만 한다. 판 갱신 채택·되돌리기·선적용 끝 뒤에는
-- 이 시각 전에 보고된 목록(앞 판·후보 판으로 본 목록)을 운영 계약과 비교하지 않는다.
ALTER TABLE mint.servers ADD COLUMN local_tools_since timestamptz;
