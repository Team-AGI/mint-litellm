"""설치 키 인증 주체로만 호출할 수 있는 중계 자격 갱신 경로."""

from plugin_helpers import KEY
from test_endpoint_routes import KEY_HEADER, FakeDatabase, build


def test_relay_is_scoped_to_the_authenticated_install_and_never_cached(tmp_path, monkeypatch):
    async def renew(self, instance_id, key_token, user_id, raw):
        return "new-key" if key_token == KEY and raw == "sk-user" else None

    monkeypatch.setattr(FakeDatabase, "relay_credential", renew, raising=False)
    client, _ = build(tmp_path)
    route = "/mint/v1/endpoint/relay"
    response = client.post(route, headers=KEY_HEADER)
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"key": "new-key"}
    other = client.post(route, headers={"Authorization": "Bearer sk-other"})
    assert other.status_code == 403 and "new-key" not in other.text
    assert client.post(route).status_code == 401
