#!/usr/bin/env bash
# MINT 배포 보조 스크립트: up | status | bootstrap | password | backup | restore | upgrade | heal | cli
set -euo pipefail
cd "$(dirname "$0")"

COMPOSE=(docker compose --env-file .env -f compose.yaml)
BUNDLE_FILE=/bundles/mint.tar.gz

fail() { echo "$*" >&2; exit 1; }

# 설정되지 않은 키는 빈 값이다(이전 .env에는 없는 키가 있다).
env_value() {
    grep -E "^$1=" .env | head -n1 | cut -d= -f2- || true
}

# .env 끝에 개행이 없으면 덧붙인 값이 마지막 줄에 붙어 버리므로 개행을 먼저 보장한다.
append_env() {
    if [ -s .env ] && [ -n "$(tail -c 1 .env)" ]; then
        printf '\n' >> .env
    fi
    printf '%s=%s\n' "$1" "$2" >> .env
}

# 인자 지문 키는 저장소 밖 비밀 파일에 둔다. 디렉터리(0700)만 준비하고, 파일과 키는 init이 만든다.
ensure_secrets() {
    local dir
    dir="$(env_value MINT_SECRETS_DIR)"
    if [ -z "$dir" ]; then
        dir="$HOME/.config/mint"
        sed -i '/^MINT_SECRETS_DIR=/d' .env
        append_env MINT_SECRETS_DIR "$dir"
    fi
    mkdir -p "$dir"
    chmod 700 "$dir"
}

# LiteLLM 키 두 개를 마스터 키로 한 번씩 만들어 비밀 폴더에 둔다. 파일이 있으면 그대로 쓴다.
# - kit: 직원 화면의 단말 설치 묶음이 사용자 키를 발급할 때 쓰는 키(/key/generate, /key/delete만 연 키).
# - control: 제어 평면 키(MINT_LITELLM_KEY). 승인·동기화·수용검증에 필요한 경로만 연다.
# 만들지 못해도 기동은 계속하며(해당 기능만 막힌다) 다음 up·upgrade가 다시 시도한다.
KEY_ISSUER_SCRIPT=$(cat <<'PY'
import json, os, secrets, sys, time, urllib.error, urllib.request
base = "http://litellm:4000"
headers = {"Authorization": "Bearer " + os.environ["LITELLM_MASTER_KEY"],
           "Content-Type": "application/json"}
if os.environ["KEY_KIND"] in ("control", "control-refresh"):
    from mint_litellm.control.litellm_control import STAGE2_ALLOWED_ROUTES
    from mint_litellm.types.cli_commands import CONTROL_PLANE_ALLOWED_ROUTES
    user, prefix = "mint-control", "mint-control-"
    routes = [*CONTROL_PLANE_ALLOWED_ROUTES, *STAGE2_ALLOWED_ROUTES]
else:
    user, prefix = "mint-kit-issuer", "mint-kit-issuer-"
    routes = ["/key/generate", "/key/delete"]


def post(path, body):
    request = urllib.request.Request(base + path, json.dumps(body).encode(), headers, method="POST")
    with urllib.request.urlopen(request, timeout=10) as reply:
        return json.loads(reply.read() or b"{}")


deadline = time.time() + 120
if os.environ["KEY_KIND"] == "control-refresh":
    # 이미 있는 제어 키의 허용 경로를 이 판본의 목록으로 맞춘다(새 기능의 경로가 빠지지 않게).
    # 업그레이드는 LiteLLM을 막 다시 띄운 직후라 응답할 때까지 기다린다.
    while True:
        try:
            post("/key/update", {"key": os.environ["EXISTING_KEY"], "allowed_routes": routes})
            sys.exit(0)
        except urllib.error.HTTPError:
            sys.exit(1)
        except OSError:
            if time.time() > deadline:
                sys.exit(1)
            time.sleep(3)

while True:
    try:
        try:
            post("/user/new", {"user_id": user, "user_role": "proxy_admin",
                               "auto_create_key": False})
        except urllib.error.HTTPError:
            pass  # 이미 있는 사용자
        print(post("/key/generate", {
            "user_id": user,
            "key_alias": prefix + secrets.token_hex(4),
            "allowed_routes": routes,
        })["key"])
        break
    except urllib.error.HTTPError:
        sys.exit(1)
    except OSError:
        if time.time() > deadline:
            sys.exit(1)
        time.sleep(3)
PY
)

# 비밀 폴더 파일이 없을 때만 키를 만들어 쓴다. 성공하면 0, 만들지 못하면 1.
issue_key() {
    local kind="$1" file="$2" key
    [ -s "$file" ] && return 0
    key="$(env "LITELLM_MASTER_KEY=$(env_value LITELLM_MASTER_KEY)" \
        "${COMPOSE[@]}" run --rm --no-deps -T -e LITELLM_MASTER_KEY -e "KEY_KIND=$kind" \
        --entrypoint python control -c "$KEY_ISSUER_SCRIPT" < /dev/null | tail -n 1)" || key=""
    [[ "$key" =~ ^sk-[A-Za-z0-9_-]+$ ]] || return 1
    (umask 077; printf '%s\n' "$key" > "$file")
}

# DB를 비운 뒤 비밀 폴더에 남은 옛 키는 새 LiteLLM에 없다. 없다고 확인될 때만 치우고 새로 발급한다
# (LiteLLM에 닿지 않으면 그대로 둔다).
key_state() {
    env "LITELLM_MASTER_KEY=$(env_value LITELLM_MASTER_KEY)" "CHECK_KEY=$(head -n 1 "$1")" \
        "${COMPOSE[@]}" run --rm --no-deps -T -e LITELLM_MASTER_KEY -e CHECK_KEY \
        --entrypoint python control -c '
import os, urllib.error, urllib.parse, urllib.request
query = urllib.parse.urlencode({"key": os.environ["CHECK_KEY"]})
request = urllib.request.Request("http://litellm:4000/key/info?" + query,
    headers={"Authorization": "Bearer " + os.environ["LITELLM_MASTER_KEY"]})
try:
    urllib.request.urlopen(request, timeout=20)
    print("present")
except urllib.error.HTTPError as error:
    print("missing" if error.code in (400, 404) else "unknown")
except Exception:
    print("unknown")
' < /dev/null 2>/dev/null | tail -n 1
}

drop_stale_key() {
    local file="$1"
    [ -s "$file" ] || return 0
    [ "$(key_state "$file")" = "missing" ] || return 0
    mv "$file" "$file.stale-$(date -u +%Y%m%dT%H%M%SZ)"
    echo "$(basename "$file")가 LiteLLM에 없어 새로 발급합니다." >&2
}

# LiteLLM 컨테이너는 compose 값 치환으로 설치 묶음 키 발급 키를 받는다(앱 자격·PC 키 해제가 쓴다).
# 키는 LiteLLM이 뜬 뒤 만들어지므로 이미 있는 키를 먼저 내보내 두어야 다음 기동에 실린다.
load_kit_issuer_key() {
    local dir
    [ -f .env ] || return 0
    [ -z "${MINT_KIT_ISSUER_KEY:-}" ] || return 0
    [ -z "$(env_value MINT_KIT_ISSUER_KEY)" ] || return 0
    dir="$(env_value MINT_SECRETS_DIR)"
    if [ -n "$dir" ] && [ -s "$dir/kit_issuer.key" ]; then
        MINT_KIT_ISSUER_KEY="$(head -n 1 "$dir/kit_issuer.key")"
        export MINT_KIT_ISSUER_KEY
    fi
}

ensure_kit_issuer_key() {
    local file
    file="$(env_value MINT_SECRETS_DIR)/kit_issuer.key"
    drop_stale_key "$file"
    if ! issue_key kit "$file"; then
        echo "단말 설치 묶음 키를 만들지 못했습니다. 다음 up·upgrade에서 다시 시도합니다." >&2
        return 0
    fi
    MINT_KIT_ISSUER_KEY="$(head -n 1 "$file")"
    export MINT_KIT_ISSUER_KEY
    write_service_env
    # 처음 만든 키는 이미 뜬 LiteLLM에 없다: 바뀐 값으로 다시 만든다(같으면 compose가 그대로 둔다).
    if [ -n "$("${COMPOSE[@]}" ps -q litellm 2>/dev/null < /dev/null)" ]; then
        "${COMPOSE[@]}" up -d --wait litellm < /dev/null >/dev/null 2>&1 || true
    fi
}

# 제어 평면 키는 .env의 MINT_LITELLM_KEY가 우선이고, 없으면 비밀 폴더의 control.key를 쓴다.
# 새로 만들었으면 init을 다시 실행해 도구 목록 면제 키로 저장한다.
load_control_key() {
    local file
    file="$(env_value MINT_SECRETS_DIR)/control.key"
    if [ -z "$(env_value MINT_LITELLM_KEY)" ] && [ -s "$file" ]; then
        MINT_LITELLM_KEY="$(head -n 1 "$file")"
        export MINT_LITELLM_KEY
    fi
    write_service_env
}

# 콘솔·작업 실행기는 compose env_file로 이 파일의 키를 받는다(docker compose를 직접 실행해도 들어간다).
# .env의 MINT_* 운영 설정도 함께 싣는다. settings.env(비밀이 아닌 설정)는 플러그인·작업 실행기·콘솔이,
# services.env(키와 비밀 설정 포함)는 작업 실행기·콘솔만 받는다. DB 비밀번호·운영자 토큰은 넣지 않는다.
write_service_env() {
    local dir control kit
    dir="$(env_value MINT_SECRETS_DIR)"
    [ -n "$dir" ] && [ -d "$dir" ] || return 0
    control="$(env_value MINT_LITELLM_KEY)"
    [ -n "$control" ] || control="$(head -n 1 "$dir/control.key" 2>/dev/null || true)"
    kit="$(env_value MINT_KIT_ISSUER_KEY)"
    [ -n "$kit" ] || kit="$(head -n 1 "$dir/kit_issuer.key" 2>/dev/null || true)"
    local settings
    settings="$(grep -E '^MINT_[A-Z0-9_]+=' .env 2>/dev/null \
        | grep -vE '^MINT_(OPERATOR_TOKEN|LITELLM_KEY|KIT_ISSUER_KEY|REDIS_PASSWORD|[A-Z0-9_]*DB_PASSWORD)=' || true)"
    (umask 077 && {
        printf 'MINT_LITELLM_KEY=%s\nMINT_KIT_ISSUER_KEY=%s\n' "$control" "$kit"
        [ -z "$settings" ] || printf '%s\n' "$settings"
    } > "$dir/services.env")
    (umask 077 && { printf '%s\n' "$settings" | grep -vE '^MINT_[A-Z0-9_]*(_KEY|_KEY_PREVIOUS|_SECRET|_BOT_TOKEN)=' \
        || true; } > "$dir/settings.env")
}

ensure_control_key() {
    local file="$(env_value MINT_SECRETS_DIR)/control.key"
    [ -z "$(env_value MINT_LITELLM_KEY)" ] || return 0
    drop_stale_key "$file"
    if [ ! -s "$file" ]; then
        if ! issue_key control "$file"; then
            echo "제어 평면 키를 만들지 못했습니다. 다음 up·upgrade에서 다시 시도합니다." >&2
            return 0
        fi
        load_control_key
        admin_cli init --out /app/config/litellm.mint.yaml \
            --fix-config /app/config/litellm.config.yaml >/dev/null
    fi
    load_control_key
    refresh_control_routes "$file"
}

# mint.sh가 만든 제어 키(비밀 폴더 파일)의 허용 경로를 판본마다 다시 맞춘다. 실패해도 기동은 계속한다.
refresh_control_routes() {
    local file="$1" key
    key="$(env_value MINT_LITELLM_KEY)"
    if [ -z "$key" ] && [ -s "$file" ]; then
        key="$(head -n 1 "$file")"
    fi
    [ -n "$key" ] || return 0
    env "LITELLM_MASTER_KEY=$(env_value LITELLM_MASTER_KEY)" "EXISTING_KEY=$key" \
        "${COMPOSE[@]}" run --rm --no-deps -T -e LITELLM_MASTER_KEY -e EXISTING_KEY \
        -e KEY_KIND=control-refresh --entrypoint python control -c "$KEY_ISSUER_SCRIPT" \
        < /dev/null >/dev/null 2>&1 \
        || echo "제어 평면 키의 허용 경로를 갱신하지 못했습니다. 다음 up·upgrade에서 다시 시도합니다." >&2
}

# 첫 관리자 토큰과 이후 명령이 쓰는 토큰은 비밀 폴더의 operator.token에 둔다(환경 변수가 있으면 그것이 우선).
load_operator_token() {
    local file
    file="$(env_value MINT_SECRETS_DIR)/operator.token"
    if [ -z "${MINT_OPERATOR_TOKEN:-}" ] && [ -z "$(env_value MINT_OPERATOR_TOKEN)" ] && [ -s "$file" ]; then
        MINT_OPERATOR_TOKEN="$(head -n 1 "$file")"
        export MINT_OPERATOR_TOKEN
    fi
}

# 비밀값은 .env에 없거나 비어 있을 때만 새로 만든다(base64url, 무작위 32바이트). 이미 있는 값은 바꾸지 않는다.
random_secret() {
    head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
}

ensure_generated() {
    local name
    for name in POSTGRES_PASSWORD MINT_PLUGIN_DB_PASSWORD MINT_CONTROL_DB_PASSWORD MINT_EXPORT_HMAC_KEY MINT_WEBHOOK_HMAC_KEY MINT_WORKER_DB_PASSWORD MINT_STAFF_DB_PASSWORD MINT_REDIS_PASSWORD; do
        if [ -z "$(env_value "$name")" ]; then
            sed -i "/^${name}=/d" .env
            append_env "$name" "$(random_secret)"
        fi
    done
    if [ -z "$(env_value LITELLM_MASTER_KEY)" ]; then  # LiteLLM은 sk-로 시작하는 마스터 키만 받는다
        sed -i '/^LITELLM_MASTER_KEY=/d' .env
        append_env LITELLM_MASTER_KEY "sk-$(random_secret)"
    fi
    # 단말 키트 자동 갱신의 서명 키(Ed25519 씨앗). 설치 때 한 번 만들고 바꾸지 않는다(바꾸면 설치된 단말이 갱신을 거절한다).
    if [ -z "$(env_value MINT_KIT_SIGNING_KEY)" ]; then
        sed -i '/^MINT_KIT_SIGNING_KEY=/d' .env
        append_env MINT_KIT_SIGNING_KEY "$(random_secret)"
    fi
    # 설치 묶음이 단말에서 부르는 판정 주소. 비어 있으면 묶음이 컨테이너 안 주소를 적어 단말에서 쓸 수 없다.
    if [ -z "$(env_value MINT_ENDPOINT_PUBLIC_URL)" ]; then
        local lite_origin
        lite_origin="$(env_value MINT_LITELLM_UI_URL | sed -nE 's#^(https?://[^/:]+).*#\1#p')"
        if [ -n "$lite_origin" ]; then
            sed -i '/^MINT_ENDPOINT_PUBLIC_URL=/d' .env
            append_env MINT_ENDPOINT_PUBLIC_URL "${lite_origin}:$(env_value MINT_LITELLM_PORT)"
        fi
    fi
    # 알림·거절 오류의 화면 링크에 쓰는 콘솔 주소. 비어 있으면 LiteLLM 화면 주소의 호스트와 콘솔 포트로 정한다.
    if [ -z "$(env_value MINT_CONSOLE_URL)" ]; then
        local ui origin
        ui="$(env_value MINT_LITELLM_UI_URL)"
        origin="$(printf '%s' "$ui" | sed -nE 's#^(https?://[^/:]+).*#\1#p')"
        if [ -n "$origin" ]; then
            sed -i '/^MINT_CONSOLE_URL=/d' .env
            append_env MINT_CONSOLE_URL "${origin}:$(env_value MINT_CONSOLE_PORT)"
        fi
    fi
    chmod 600 .env
}

# 서명 키는 base64url(디코딩하면 32바이트 이상)이어야 한다. 잘못된 값이면 LiteLLM이 트레이스백으로 죽으므로 먼저 막는다.
check_hmac_keys() {
    local name value
    for name in MINT_EXPORT_HMAC_KEY MINT_EXPORT_HMAC_KEY_PREVIOUS MINT_WEBHOOK_HMAC_KEY; do
        value="$(env_value "$name")"
        [ -z "$value" ] || [[ "$value" =~ ^[A-Za-z0-9_-]{43,}={0,2}$ ]] || fail "$name 형식이 올바르지 않습니다. 디코딩하면 32바이트 이상인 base64url 문자열이어야 합니다. 비워 두면 새로 만들며, 직접 만들려면 head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=' 로 만드십시오."
    done
}

require_env() {
    [ -f .env ] || fail ".env가 없습니다. .env.example을 복사해 값을 채우십시오."
    # control의 읽기 전용 바인드 마운트가 호스트 폴더를 root 소유로 만들기 전에 준비한다.
    mkdir -p policy-overrides
    ensure_secrets
    ensure_generated
    check_hmac_keys
    load_control_key
    load_operator_token
}

# 관리자 권한(마이그레이션·역할 생성)이 필요한 명령은 슈퍼유저 접속으로 실행한다.
admin_cli() {
    # 비밀번호는 명령 인자가 아니라 환경으로 넘긴다(-e VAR는 호출한 쪽 환경에서 값을 상속한다).
    env \
        "MINT_DATABASE_URL=postgresql://postgres:$(env_value POSTGRES_PASSWORD)@postgres:5432/mint" \
        "MINT_PLUGIN_DB_PASSWORD=$(env_value MINT_PLUGIN_DB_PASSWORD)" \
        "MINT_CONTROL_DB_PASSWORD=$(env_value MINT_CONTROL_DB_PASSWORD)" \
        "MINT_WORKER_DB_PASSWORD=$(env_value MINT_WORKER_DB_PASSWORD)" \
        "MINT_STAFF_DB_PASSWORD=$(env_value MINT_STAFF_DB_PASSWORD)" \
        "${COMPOSE[@]}" run --rm --no-deps \
        -e MINT_DATABASE_URL -e MINT_PLUGIN_DB_PASSWORD -e MINT_CONTROL_DB_PASSWORD \
        -e MINT_WORKER_DB_PASSWORD -e MINT_STAFF_DB_PASSWORD ${MINT_LITELLM_KEY:+-e MINT_LITELLM_KEY} \
        control "$@"
}

cli() {
    "${COMPOSE[@]}" run --rm ${MINT_LITELLM_KEY:+-e MINT_LITELLM_KEY} control "$@"
}

# --save-token <경로>는 컨테이너 안이 아니라 이 호스트의 경로에 저장해야 한다. 컨테이너는 --rm이라
# 안에 쓴 파일이 사라지므로, 토큰을 JSON으로 받아 여기서 0600 파일로 쓴다.
cli_save_token() {
    local path="" arg skip=0 args=() reply token pattern
    for arg in "$@"; do
        if [ "$skip" -eq 1 ]; then path="$arg"; skip=0
        elif [ "$arg" = "--save-token" ]; then skip=1
        elif [[ "$arg" == --save-token=* ]]; then path="${arg#--save-token=}"
        else args+=("$arg"); fi
    done
    [ "$skip" -eq 0 ] && [ -n "$path" ] || fail "--save-token에는 저장할 경로가 필요합니다."
    [ ! -e "$path" ] || fail "$path이(가) 이미 있어 덮어쓰지 않습니다."
    [ -d "$(dirname "$path")" ] || fail "$(dirname "$path") 폴더가 없습니다."
    reply="$("${COMPOSE[@]}" run --rm -T ${MINT_LITELLM_KEY:+-e MINT_LITELLM_KEY} control --json         "${args[@]}")" || { echo "$reply" >&2; fail "명령이 실패했습니다."; }
    pattern='"token": *"([A-Za-z0-9_-]+)"'
    [[ "$reply" =~ $pattern ]] || fail "토큰을 받지 못했습니다."
    token="${BASH_REMATCH[1]}"
    (umask 077; printf '%s
' "$token" > "$path") || fail "토큰을 $path에 쓰지 못했습니다."
    echo "토큰을 $path에 저장했습니다. 이 파일을 --token-file로 주면 인증됩니다."
}

# --key-file <호스트 경로>는 컨테이너에서 읽을 수 없으므로(소유자 전용 파일) 표준 입력으로 넘긴다.
cli_key_file() {
    local path="" arg skip=0 args=()
    for arg in "$@"; do
        if [ "$skip" -eq 1 ]; then path="$arg"; skip=0
        elif [ "$arg" = "--key-file" ]; then skip=1
        elif [[ "$arg" == --key-file=* ]]; then path="${arg#--key-file=}"
        else args+=("$arg"); fi
    done
    [ "$skip" -eq 0 ] && [ -n "$path" ] || fail "--key-file에는 키 파일의 경로가 필요합니다."
    [ -r "$path" ] || fail "키 파일을 읽을 수 없습니다: $path"
    "${COMPOSE[@]}" run --rm -T ${MINT_LITELLM_KEY:+-e MINT_LITELLM_KEY} control "${args[@]}" --key-file /dev/stdin < "$path"
}

# 정책 엔진은 번들 파일이 있어야 기동한다. 파일이 없으면 저장소의 기본 정책으로 첫 번들을 게시하고,
# 판본 등록과 활성화는 policy activate가 수행한다.
ensure_bundle() {
    "${COMPOSE[@]}" run --rm --no-deps -T --entrypoint python control -c "
from pathlib import Path
from mint_litellm.plugin.policy.bundle import prepare_bundle, publish_bundle
target = Path('${BUNDLE_FILE}')
if not target.exists():
    publish_bundle(target, prepare_bundle(Path('/opt/mint'), 'initial').archive)
"
}

# 서비스는 비루트 사용자(65532)로 돈다. 이전 판본이 루트로 만든 볼륨은 소유자를 맞춰야 쓸 수 있다.
fix_volume_owners() {
    "${COMPOSE[@]}" run --rm --no-deps -T --user 0 --entrypoint chown control \
        -R 65532:65532 /var/lib/mint/export /bundles < /dev/null
    "${COMPOSE[@]}" run --rm --no-deps -T --user 0 --entrypoint chown litellm \
        -R 65532:65532 /var/lib/mint/buffer < /dev/null
    # 새 볼륨은 이미지의 root 소유 폴더를 그대로 받는다. 묶음·검사 볼륨이 root면 작업 실행기가
    # 로컬 신청 검사에서 PermissionError로 재시도만 반복한다(클린 설치 실측).
    "${COMPOSE[@]}" run --rm --no-deps -T --user 0 --entrypoint chown worker \
        -R 65532:65532 /var/lib/mint/packs /var/lib/mint/inspect /var/lib/mint/inspect-work \
        /var/lib/mint/scan < /dev/null
    # 설정 폴더는 운영자 파일이라 소유자는 두고 그룹에만 읽기를 연다.
    "${COMPOSE[@]}" run --rm --no-deps -T --user 0 --entrypoint sh control \
        -c 'chgrp -R 65532 /app/config && chmod -R g+rX /app/config' < /dev/null
}

# backups는 운영자 계정이 쓴다. 예약 백업 컨테이너가 먼저 만들면 root 소유가 되어 ./mint.sh backup이
# 하위 폴더를 만들지 못하므로, 미리 만들고 이미 root 소유면 운영자 계정으로 돌려놓는다.
ensure_backup_dir() {
    mkdir -p backups 2>/dev/null || true
    [ -w backups ] && return 0
    "${COMPOSE[@]}" run --rm --no-deps -T --user 0 --entrypoint chown backup         "$(id -u):$(id -g)" /backups < /dev/null
}

# LiteLLM은 처음 뜰 때 40~60초 걸린다. 준비될 때까지 기다리고, 실패하면 최근 로그와 함께 멈춘다.
wait_litellm() {
    echo "LiteLLM이 준비될 때까지 기다립니다(처음에는 40~60초 걸립니다)."
    "${COMPOSE[@]}" up -d --wait litellm >/dev/null 2>&1 && return 0
    echo "LiteLLM이 준비되지 않았습니다. 최근 로그:" >&2
    "${COMPOSE[@]}" logs --tail 20 litellm >&2 || true
    fail "원인을 고친 뒤 ./mint.sh up을 다시 실행하십시오(전체 로그: docker compose logs litellm)."
}

# 호스트 주기 실행이 부른다. 제어 키·단말 설치 묶음 키가 LiteLLM에서 사라졌을 때만 다시 발급해 재기동한다.
cmd_heal() {
    require_env
    if command -v flock >/dev/null 2>&1; then
        exec 9> .heal.lock
        flock -n 9 || exit 0
    fi
    local dir file bad=0
    dir="$(env_value MINT_SECRETS_DIR)"
    for file in "$dir/kit_issuer.key" "$dir/control.key"; do
        [ -s "$file" ] || continue
        if [ "$file" = "$dir/control.key" ] && [ -n "$(env_value MINT_LITELLM_KEY)" ]; then continue; fi
        if [ "$(key_state "$file")" = "missing" ]; then bad=1; fi
    done
    if [ "$bad" -eq 0 ]; then
        echo "키 점검: 거부된 키 없음"
        return 0
    fi
    echo "거부된 키를 다시 발급합니다." >&2
    ensure_kit_issuer_key
    ensure_control_key
    "${COMPOSE[@]}" --profile worker up -d --force-recreate worker inspector < /dev/null
    "${COMPOSE[@]}" --profile console up -d --force-recreate console < /dev/null
}

# 10분마다 heal을 돌리는 사용자 단위 등록(sudo 없음). systemd 사용자 타이머가 되면 그것, 아니면 crontab.
# MINT_AUTO_HEAL=0이면 등록하지 않고 있으면 지운다. 실패해도 기동은 계속한다.
HEAL_ID="mint-heal-$(printf %s "$PWD" | cksum | cut -d' ' -f1)"
HEAL_UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
heal_cron_strip() { { crontab -l 2>/dev/null < /dev/null || true; } | grep -v "# $HEAL_ID$" || true; }
write_unit() { # 내용이 다르면 쓰고 1을 낸다
    local file="$1" text="$2"
    printf '%b' "$text" | cmp -s - "$file" 2>/dev/null && return 0
    printf '%b' "$text" > "$file"
    HEAL_CHANGED=1
}
register_heal() {
    HEAL_CHANGED=0
    if [ "$(env_value MINT_AUTO_HEAL)" = "0" ]; then
        # 설치 후 사용자 타이머의 사용 가능 여부가 바뀌어도 두 곳의 등록을 모두 정리한다.
        if [ -e "$HEAL_UNIT_DIR/$HEAL_ID.timer" ] || [ -e "$HEAL_UNIT_DIR/$HEAL_ID.service" ]; then
            if command -v systemctl >/dev/null 2>&1; then
                systemctl --user disable --now "$HEAL_ID.timer" < /dev/null || true
            fi
            rm -f -- "$HEAL_UNIT_DIR/$HEAL_ID.timer" "$HEAL_UNIT_DIR/$HEAL_ID.service"
            if command -v systemctl >/dev/null 2>&1; then
                systemctl --user daemon-reload < /dev/null || true
            fi
        fi
        local cron
        if cron=$(crontab -l 2>/dev/null < /dev/null) && grep -q "# $HEAL_ID$" <<< "$cron"; then
            grep -v "# $HEAL_ID$" <<< "$cron" | crontab - || true
        fi
        return 0
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1 < /dev/null; then
        mkdir -p "$HEAL_UNIT_DIR"
        write_unit "$HEAL_UNIT_DIR/$HEAL_ID.service" "[Unit]\nDescription=MINT 키 거부 자동 복구\n\n[Service]\nType=oneshot\nWorkingDirectory=$PWD\nExecStart=/usr/bin/env bash $PWD/mint.sh heal\n"
        write_unit "$HEAL_UNIT_DIR/$HEAL_ID.timer" "[Unit]\nDescription=MINT 키 거부 자동 복구(10분마다)\n\n[Timer]\nOnBootSec=5min\nOnUnitActiveSec=10min\n\n[Install]\nWantedBy=timers.target\n"
        if [ "$HEAL_CHANGED" -eq 1 ]; then
            systemctl --user daemon-reload < /dev/null || true
            systemctl --user enable --now "$HEAL_ID.timer" < /dev/null || true
            # 로그아웃 뒤에도 타이머가 돌게 한다(자기 사용자는 sudo 없이 된다).
            loginctl enable-linger "$(id -un)" < /dev/null >/dev/null 2>&1 || true
        fi
        return 0
    fi
    command -v crontab >/dev/null 2>&1 || return 0
    { heal_cron_strip; echo "*/10 * * * * cd '$PWD' && ./mint.sh heal >/dev/null 2>>.heal.log < /dev/null # $HEAL_ID"; } \
        | crontab - || true
}

cmd_up() {
    require_env
    mkdir -p config
    [ -f config/litellm.config.yaml ] || cp litellm.config.example.yaml config/litellm.config.yaml
    "${COMPOSE[@]}" build litellm
    "${COMPOSE[@]}" up -d --wait postgres
    fix_volume_owners
    admin_cli init --out /app/config/litellm.mint.yaml \
        --fix-config /app/config/litellm.config.yaml >/dev/null
    prepare_default_root
    ensure_bundle
    "${COMPOSE[@]}" up -d opa litellm
    wait_litellm
    ensure_kit_issuer_key
    ensure_control_key
    "${COMPOSE[@]}" --profile worker up -d worker inspector
    start_scanner
    "${COMPOSE[@]}" --profile console up -d console
    ensure_backup_dir
    "${COMPOSE[@]}" up -d backup
    ensure_default_root
    register_heal
    echo "기동했습니다."
    next_step
}

# 다음에 할 일 한 줄. 첫 관리자가 없으면 만드는 명령을, 있으면 상태 확인을 안내한다.
next_step() {
    if [ -z "${MINT_OPERATOR_TOKEN:-}" ] && [ -z "$(env_value MINT_OPERATOR_TOKEN)" ]; then
        echo "다음: ./mint.sh bootstrap <이름> <LiteLLM 사용자 식별자>  (첫 관리자를 만들고 기본 정책을 적용합니다)"
    else
        echo "상태: ./mint.sh status"
    fi
}

# 토큰이 없으면 상태 대신 할 일만 보인다(운영자가 아직 없을 때도 실행된다).
cmd_status() {
    require_env
    "${COMPOSE[@]}" ps
    if [ -z "${MINT_OPERATOR_TOKEN:-}" ] && [ -z "$(env_value MINT_OPERATOR_TOKEN)" ]; then
        cli doctor
    else
        cli status
    fi
}

# 첫 관리자를 만들어 토큰을 비밀 폴더에 두고(이후 mint.sh 명령이 자동으로 씁니다) 기본 정책을 적용한다.
# 첫 관리자가 될 LiteLLM 사용자가 없으면 관리자 역할로 만든다(LiteLLM 화면의 마스터 키 로그인은 막혀 있어
# 운영자가 따로 만들 길이 없다). 이미 있으면 그대로 둔다.
ensure_litellm_admin() {
    env "LITELLM_MASTER_KEY=$(env_value LITELLM_MASTER_KEY)" "MINT_NEW_ADMIN=$1" \
        "${COMPOSE[@]}" run --rm --no-deps -T -e LITELLM_MASTER_KEY -e MINT_NEW_ADMIN \
        --entrypoint python control -c '
import json, os, sys, urllib.error, urllib.parse, urllib.request
base, user = "http://litellm:4000", os.environ["MINT_NEW_ADMIN"]
headers = {"Authorization": "Bearer " + os.environ["LITELLM_MASTER_KEY"], "Content-Type": "application/json"}
def call(path, body=None):
    request = urllib.request.Request(base + path, None if body is None else json.dumps(body).encode(),
                                     headers, method="GET" if body is None else "POST")
    with urllib.request.urlopen(request, timeout=20) as reply:
        return json.loads(reply.read() or b"{}")
try:
    call("/user/info?" + urllib.parse.urlencode({"user_id": user}))
    sys.exit(0)
except urllib.error.HTTPError as error:
    if error.code not in (400, 404):
        sys.exit(1)
call("/user/new", {"user_id": user, "user_role": "proxy_admin", "auto_create_key": False})
print("LiteLLM 사용자 " + user + "을(를) 관리자 역할로 만들었습니다.")
'
}

# 첫 관리자 운영자를 만들어 토큰을 비밀 폴더에 두고 기본 정책을 적용한다. 실패하면 이유를 알리고 1을 돌려준다.
create_first_operator() {
    local file reply token pattern
    file="$(env_value MINT_SECRETS_DIR)/operator.token"
    reply="$("${COMPOSE[@]}" run --rm -T ${MINT_LITELLM_KEY:+-e MINT_LITELLM_KEY} control --json         operator bootstrap --name "$1" --user-id "$2")" || { echo "첫 관리자를 만들지 못했습니다." >&2; return 1; }
    pattern='"token": *"([A-Za-z0-9_-]+)"'
    [[ "$reply" =~ $pattern ]] || { echo "토큰을 받지 못했습니다." >&2; return 1; }
    token="${BASH_REMATCH[1]}"
    (umask 077; printf '%s
' "$token" > "$file") || { echo "토큰을 $file에 쓰지 못했습니다. 토큰: $token" >&2; return 1; }
    load_operator_token
    cli policy activate initial || echo "기본 정책을 적용하지 못했습니다. ./mint.sh status로 확인하십시오." >&2
    echo "첫 관리자 $1을(를) 만들었습니다. 토큰은 $file에 있습니다."
}

cmd_bootstrap() {
    require_env
    [ "$#" -eq 2 ] || fail "사용법: ./mint.sh bootstrap <이름> <LiteLLM 사용자 식별자>"
    local file
    file="$(env_value MINT_SECRETS_DIR)/operator.token"
    [ ! -e "$file" ] || fail "$file이 이미 있습니다. 첫 관리자는 한 번만 만들 수 있습니다."
    ensure_litellm_admin "$2" || fail "LiteLLM 사용자 $2을(를) 만들지 못했습니다. LiteLLM이 떠 있는지 ./mint.sh status로 확인하십시오."
    create_first_operator "$1" "$2" || exit 1
    echo "상태: ./mint.sh status"
    issue_ui_password "$2" || true
}

# 새 설치와 DB 초기화 뒤(MINT 운영자가 한 명도 없을 때)는 기본 관리자 root(비밀번호 rootroot)와 admin1~3(adminadmin)을 만든다.
# LiteLLM이 뜨기 전에 확인해, 설정에 비밀번호 규칙이 없으면 완화 값을 넣고(운영자가 적은 값은 그대로 둔다)
# 뜬 뒤에 root를 LiteLLM 사용자와 MINT 운영자로 만든다. 운영자가 있으면(업그레이드·재기동) 아무것도 하지 않는다.
NEED_DEFAULT_ROOT=0
prepare_default_root() {
    local count reply
    # 새 DB에서는 이 시점에 MINT 스키마가 아직 없어 상태 명령이 다른 오류를 낸다. DB에서 직접 센다
    # (스키마나 표가 없으면 운영자 0명).
    count="$("${COMPOSE[@]}" exec -T postgres psql -U postgres -d mint -Atc         "SELECT CASE WHEN to_regclass('mint.operators') IS NULL THEN 0
         ELSE (SELECT count(*) FROM mint.operators) END" 2>/dev/null || echo 0)"
    [ "$count" = "0" ] || return 0
    NEED_DEFAULT_ROOT=1
    # 새 DB인데 내보내기 볼륨에 옛 파일이 남아 있으면(볼륨만 남은 재설치) 복원 판정이 새 DB를
    # 「되돌림」으로 보고 봉인·권한 동기화를 멈춘다. 옛 파일은 지우지 않고 옆 폴더로 옮긴다.
    "${COMPOSE[@]}" run --rm --no-deps -T --user 0 --entrypoint sh control -c '
d=/var/lib/mint/export
old=$(find "$d" -mindepth 1 -maxdepth 1 ! -name "stale-*" 2>/dev/null | head -1)
[ -n "$old" ] || exit 0
keep="$d/stale-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$keep"
find "$d" -mindepth 1 -maxdepth 1 ! -name "stale-*" -exec mv {} "$keep"/ \;
echo "새 DB라 옛 내보내기 파일을 ${keep#$d/}로 옮겼습니다."' < /dev/null || true
    reply="$("${COMPOSE[@]}" run --rm --no-deps -T --entrypoint python control -c "
from pathlib import Path
from mint_litellm.control.litellm_config import ensure_password_policy
print(len(ensure_password_policy(Path('/app/config/litellm.config.yaml'))))
" 2>&1)" || { echo "LiteLLM 비밀번호 규칙을 설정하지 못했습니다: $reply" >&2; return 0; }
    [ "$reply" = "0" ] && echo "config/litellm.config.yaml에 password_policy_*가 있어 그대로 둡니다. root 비밀번호가 규칙에 맞지 않으면 거부됩니다." >&2
    return 0
}

# 실패해도 기동은 계속한다.
ensure_default_root() {
    [ "$NEED_DEFAULT_ROOT" = "1" ] || return 0
    env "LITELLM_MASTER_KEY=$(env_value LITELLM_MASTER_KEY)"         "${COMPOSE[@]}" run --rm --no-deps -T -e LITELLM_MASTER_KEY         --entrypoint python control -c 'from mint_litellm.control.default_admin import main; main()'         && create_first_operator root root         && echo "관리자 콘솔 로그인: 아이디 root / 비밀번호 rootroot, admin1~3 / adminadmin (첫 로그인 뒤 바꾸십시오)"         || echo "기본 관리자를 만들지 못했습니다. ./mint.sh bootstrap <이름> <LiteLLM 사용자>로 만드십시오." >&2
}

# LiteLLM 사용자에게 관리 화면(과 콘솔)에 로그인할 비밀번호를 정해 비밀 폴더에 0600으로 두고 안내한다.
# 마스터 키는 이 명령의 컨테이너에만 넘긴다. 실패해도 호출한 쪽은 계속한다(./mint.sh password로 다시 한다).
issue_ui_password() {
    local user="$1" email="${2:-}" file reply login password p_login p_password ui
    file="$(env_value MINT_SECRETS_DIR)/ui-login-${user//[^A-Za-z0-9._@-]/_}.txt"
    [ ! -e "$file" ] || { echo "$file이 이미 있습니다. 새로 정하려면 파일을 지운 뒤 다시 실행하십시오." >&2; return 1; }
    reply="$(env "MINT_LITELLM_ADMIN_KEY=$(env_value LITELLM_MASTER_KEY)"         "${COMPOSE[@]}" run --rm -T -e MINT_LITELLM_ADMIN_KEY ${MINT_LITELLM_KEY:+-e MINT_LITELLM_KEY}         control --json user password-reset "$user" ${email:+--email "$email"})"         || { echo "$reply" >&2; echo "비밀번호를 정하지 못했습니다. ./mint.sh password $user [--email <이메일>]로 다시 시도하십시오." >&2; return 1; }
    p_login='"login": *"([^"]+)"'
    p_password='"password": *"([A-Za-z0-9._-]+)"'
    [[ "$reply" =~ $p_login ]] && login="${BASH_REMATCH[1]}" || return 1
    [[ "$reply" =~ $p_password ]] && password="${BASH_REMATCH[1]}" || return 1
    (umask 077; printf '%s %s
' "$login" "$password" > "$file") || { echo "비밀번호를 $file에 쓰지 못했습니다." >&2; return 1; }
    ui="$(env_value MINT_LITELLM_UI_URL)"
    echo "로그인 정보를 $file(아이디와 비밀번호 한 줄)에 두었습니다. 사용자에게 안전하게 전하십시오."
    echo "  아이디: $login (첫 로그인 때 LiteLLM이 비밀번호 변경을 요구합니다)"
    echo "  LiteLLM 관리 화면: ${ui:-http://<서버 주소>:$(env_value MINT_LITELLM_PORT || true)/ui}"
    echo "  MINT 콘솔: https://<콘솔 주소>  (같은 아이디·비밀번호, 포트 $(env_value MINT_CONSOLE_PORT))"
}

cmd_password() {
    require_env
    [ "$#" -ge 1 ] || fail "사용법: ./mint.sh password <LiteLLM 사용자> [--email <이메일>]"
    local user="$1"
    shift
    case "${1:-}" in
        "") issue_ui_password "$user" ;;
        --email) [ -n "${2:-}" ] || fail "--email에는 이메일이 필요합니다."; issue_ui_password "$user" "$2" ;;
        *) fail "사용법: ./mint.sh password <LiteLLM 사용자> [--email <이메일>]" ;;
    esac
}

# 단말 키트 서명 키를 돌린다: 새 키를 만들고 옛 키는 회전 기간 동안 공지 서명용으로 남긴다.
# 모든 단말이 갱신을 한 번 받은 뒤 --finish로 옛 키를 비운다.
cmd_rotate_kit_key() {
    require_env
    local old
    old="$(env_value MINT_KIT_SIGNING_KEY)"
    sed -i '/^MINT_KIT_SIGNING_KEY_PREVIOUS=/d' .env
    case "${1:-}" in
        --finish) ;;
        "")
            sed -i '/^MINT_KIT_SIGNING_KEY=/d' .env
            append_env MINT_KIT_SIGNING_KEY "$(random_secret)"
            append_env MINT_KIT_SIGNING_KEY_PREVIOUS "$old" ;;
        *) fail "사용법: ./mint.sh rotate-kit-key [--finish]" ;;
    esac
    "${COMPOSE[@]}" up -d litellm < /dev/null
    "${COMPOSE[@]}" --profile console up -d console < /dev/null
    echo "단말 키트 서명 키를 적용했습니다."
}

# 예약·콘솔 요청과 같은 실행 경로로 전체 백업을 만든다.
cmd_backup() {
    require_env
    local stamp
    ensure_backup_dir
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    stamp="$("${COMPOSE[@]}" run --rm --no-deps -T backup once "$stamp" < /dev/null)"
    [[ $stamp =~ ^[0-9]{8}T[0-9]{6}Z$ && -s "backups/$stamp/SHA256SUMS" ]] \
        || fail "완료된 백업 폴더를 확인할 수 없습니다."
    BACKUP_DIR="backups/$stamp"
    echo "백업: $BACKUP_DIR (두 데이터베이스, 정책과 설정, 실행 묶음, 감사 내보내기, 미전송 기록, SHA256SUMS)"
    echo "이 백업에는 .env와 비밀 폴더($(env_value MINT_SECRETS_DIR))가 들어 있지 않습니다. 두 곳도 따로 안전하게 보관하십시오."
}

restore_state() {
    "${COMPOSE[@]}" run --rm --no-deps -T -v "$1:/backup:ro" restore-files "$2" < /dev/null
}

restore_policy_files() {
    "${COMPOSE[@]}" run --rm --no-deps -T --entrypoint python control -c '
import os, sys
from pathlib import Path

from mint_litellm.plugin.policy.bundle import _archive_identity, publish_bundle

phase, target, config = sys.argv[1:]
archive = sys.stdin.buffer.read()
identity = _archive_identity(archive)
if identity is None:
    sys.exit("백업의 mint.tar.gz가 손상됐거나 판본·해시가 일치하지 않습니다.")
if phase == "check":
    import yaml
    try:
        document = yaml.safe_load(Path("/app/config", config).read_bytes())
    except (OSError, yaml.YAMLError):
        sys.exit("백업의 LiteLLM 설정을 읽을 수 없습니다.")
    if not isinstance(document, dict):
        sys.exit("백업의 LiteLLM 설정은 YAML 객체여야 합니다.")
else:
    import psycopg
    with psycopg.connect(os.environ["MINT_DATABASE_URL"]) as connection:
        active = connection.execute(
            "SELECT id, bundle_sha256 FROM mint.policy_versions WHERE instance_id = %s AND status = %s",
            (os.environ.get("MINT_INSTANCE_ID") or "default", "active"),
        ).fetchone()
    if active is not None and active != identity:
        sys.exit("복구한 DB의 활성 정책 판본·해시가 백업 번들과 다릅니다.")
    publish_bundle(Path(target), archive)
' "$1" "$BUNDLE_FILE" "$2"
}

# 이전 형식의 DB 전용 백업과 정책·설정 포함 백업도 읽는다.
cmd_restore() (
    require_env
    local dir="${1:-}" database config_tmp="" step="백업 확인" stopped=0
    if [ -z "$dir" ] || [ ! -s "$dir/mint.sql" ] || [ ! -s "$dir/litellm.sql" ]; then
        fail "사용법: ./mint.sh restore <백업 폴더>(mint.sql과 litellm.sql이 있어야 합니다)"
    fi
    trap '
        code=$?
        if [ -n "$config_tmp" ]; then rm -f -- "$config_tmp"; fi
        if [ "$code" -ne 0 ]; then
            echo "복구 중단: $step" >&2
            [ "$stopped" = 0 ] || echo "서비스가 중지됐거나 복구가 일부 진행됐을 수 있습니다. 원인을 고친 뒤 같은 백업 폴더로 다시 복구하십시오." >&2
        fi
    ' EXIT
    local full=0 previous
    dir="$(cd -- "$dir" && pwd -P)"
    if [[ -e "$dir/SHA256SUMS" || -e "$dir/instance" || -e "$dir/state" || -L "$dir/SHA256SUMS" || -L "$dir/state" ]]; then
        full=1
        "${COMPOSE[@]}" build litellm
        restore_state "$dir" check
    fi
    if [ "$full" = 1 ] || [ -e "$dir/mint.tar.gz" ] || [ -e "$dir/litellm.config.yaml" ]; then
        if [ ! -s "$dir/mint.tar.gz" ] || [ ! -s "$dir/litellm.config.yaml" ]; then
            fail "전체 백업에는 mint.tar.gz와 litellm.config.yaml이 모두 있어야 합니다."
        fi
        mkdir -p config
        config_tmp="$(mktemp -p config --suffix=.restore)"
        cp -- "$dir/litellm.config.yaml" "$config_tmp"
        [ "$full" = 1 ] || "${COMPOSE[@]}" build litellm
        restore_policy_files check "${config_tmp##*/}" < "$dir/mint.tar.gz"
    else
        echo "경고: DB 전용 백업입니다. 현재 정책 번들과 LiteLLM 설정을 사용합니다. 복구 뒤 ./mint.sh cli check로 정책을 대조하십시오." >&2
    fi
    step="데이터베이스 복구"
    "${COMPOSE[@]}" up -d --wait postgres
    if [ "$full" = 1 ]; then
        # pg_dump에는 클러스터 역할이 없다. 빈 설치의 initdb가 만든 mint에만 적용한다.
        step="복구용 데이터베이스 역할 준비"
        env "MINT_DATABASE_URL=postgresql://postgres:$(env_value POSTGRES_PASSWORD)@postgres:5432/mint" \
            "${COMPOSE[@]}" run --rm --no-deps -T -e MINT_DATABASE_URL --entrypoint python control -c '
import os
import psycopg
from mint_litellm.control.db.migrate import apply_migrations
with psycopg.connect(os.environ["MINT_DATABASE_URL"]) as conn:
    if conn.execute("SELECT to_regnamespace(%s)", ("mint",)).fetchone()[0] is None:
        apply_migrations(conn)
' < /dev/null
        step="데이터베이스 복구"
    fi
    stopped=1
    "${COMPOSE[@]}" --profile worker --profile console stop litellm worker inspector console backup scanner
    if [ -n "$config_tmp" ]; then
        "${COMPOSE[@]}" stop opa
    fi
    for database in mint litellm; do
        "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres -d postgres             -c "DROP DATABASE IF EXISTS $database WITH (FORCE)" -c "CREATE DATABASE $database" < /dev/null
        "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -q -U postgres -d "$database" < "$dir/$database.sql" > /dev/null
    done
    if [ -n "$config_tmp" ]; then
        step="정책 번들과 LiteLLM 설정 복구"
        restore_policy_files publish "${config_tmp##*/}" < "$dir/mint.tar.gz"
        mv -fT -- "$config_tmp" config/litellm.config.yaml
        config_tmp=""
    fi
    if [ "$full" = 1 ]; then
        step="실행 묶음·감사 내보내기·미전송 기록 복구"
        restore_state "$dir" publish
        step="조직 정책 복구"
        ensure_backup_dir
        previous="$(mktemp -d -p backups)"
        cp -R -- "$dir/state/policy-overrides" "$previous/new"
        mv -T -- policy-overrides "$previous/original"
        mv -T -- "$previous/new" policy-overrides
        echo "복원 전 조직 정책은 $previous/original에 보관했습니다."
    fi
    step="서비스 재기동"
    cmd_up
    echo "복원했습니다: $dir"
)

# 업그레이드 단계. "설명|함수" 순서가 곧 실행 순서이며 --dry-run은 이 표만 보인다.
# 이미지 빌드·데이터베이스 확인·백업까지는 이전 판본이 그대로 돈다. 서비스를 멈춘 뒤에는 마이그레이션
# (제어 평면)이 플러그인보다 먼저 끝나야 새 열을 판정이 읽는다.
UPGRADE_STEPS=(
    "새 이미지를 빌드합니다|upgrade_build"
    "데이터베이스를 띄워 확인합니다|upgrade_postgres"
    "백업을 만들고 활성 정책을 검증합니다|upgrade_backup"
    "litellm·worker·console을 멈춥니다|upgrade_stop"
    "마이그레이션을 적용하고 LiteLLM 설정의 빠진 기본값을 채웁니다(제어 평면 먼저)|upgrade_migrate"
    "정책 카탈로그가 바뀌었으면 새 판본으로 활성화합니다|upgrade_policy"
    "LiteLLM(플러그인)을 새 이미지로 다시 띄웁니다|upgrade_litellm"
    "키를 확인하고 작업 실행기와 콘솔을 띄웁니다|upgrade_rest"
    "점검합니다(check, doctor)|upgrade_verify"
    "사람이 정할 일을 계산해 보입니다|upgrade_report"
)
UPGRADE_STEP=""
UPGRADE_STOPPED=""
BACKUP_DIR=""

upgrade_build() { "${COMPOSE[@]}" build litellm; }

# 신청 소스 검사기. 빌드·기동에 실패해도 나머지는 멈추지 않는다(신청 검사가 「검사기 응답 없음」으로 남는다).
start_scanner() {
    { "${COMPOSE[@]}" --profile worker build scanner < /dev/null \
        && "${COMPOSE[@]}" --profile worker up -d scanner < /dev/null; } \
        || echo "경고: 소스 검사기를 시작하지 못했습니다. 신청의 코드·비밀 검사가 판별 불가로 남습니다." >&2
}
upgrade_postgres() { "${COMPOSE[@]}" up -d --wait postgres; }
upgrade_backup() {
    cmd_backup
    # 새 이미지에서 이전 판본의 호환성을 읽기 전용으로 확인한다. 중지 전에 실패해야 한다.
    "${COMPOSE[@]}" run --rm --no-deps -T --entrypoint python control \
        -c 'from mint_litellm.cli_upgrade import preflight_policy; preflight_policy()' < /dev/null
}
upgrade_stop() {
    # 이전 판본이 루트로 쓰는 중에 소유자를 바꾸면 그 사이에 만든 파일이 루트로 남는다.
    UPGRADE_STOPPED=1
    "${COMPOSE[@]}" --profile worker --profile console stop litellm worker inspector console
}
upgrade_migrate() {
    fix_volume_owners
    admin_cli init --out /app/config/litellm.mint.yaml --fix-config /app/config/litellm.config.yaml >/dev/null
}
has_operator_token() {
    load_operator_token
    [ -n "${MINT_OPERATOR_TOKEN:-}" ] || [ -n "$(env_value MINT_OPERATOR_TOKEN)" ]
}
upgrade_policy() {
    ensure_bundle
    "${COMPOSE[@]}" up -d opa
    if has_operator_token; then
        cli upgrade policy
    else
        echo "운영자 토큰이 없어 정책 판본 확인을 건너뜁니다. ./mint.sh bootstrap으로 첫 관리자를 만드십시오."
    fi
}
upgrade_litellm() { "${COMPOSE[@]}" up -d litellm; }
upgrade_rest() {
    ensure_kit_issuer_key
    ensure_control_key
    if [ -n "$(env_value MINT_LITELLM_KEY)" ]; then
        refresh_control_routes "$(env_value MINT_SECRETS_DIR)/control.key"
    fi
    "${COMPOSE[@]}" --profile worker up -d worker inspector
    start_scanner
    "${COMPOSE[@]}" --profile console up -d console
    "${COMPOSE[@]}" up -d backup
}
# 방금 띄운 서비스가 응답하기까지 몇 번 다시 시도한다.
upgrade_verify() {
    if ! has_operator_token; then
        cli doctor
        return 0
    fi
    local try
    for try in 1 2 3 4 5 6; do
        if cli check; then
            cli doctor
            return 0
        fi
        [ "$try" -lt 6 ] && sleep "${MINT_UPGRADE_WAIT:-5}"
    done
    return 1
}
upgrade_report() {
    if has_operator_token; then
        cli upgrade report || echo "남은 결정을 계산하지 못했습니다. ./mint.sh cli upgrade report로 다시 실행하십시오." >&2
    else
        echo "운영자 토큰이 없어 남은 결정을 계산하지 않습니다."
    fi
}

upgrade_exit() {
    local code=$?
    [ "$code" -ne 0 ] && [ -n "$UPGRADE_STEP" ] || return 0
    echo "업그레이드를 중단했습니다: $UPGRADE_STEP 단계가 실패했습니다." >&2
    if [ -z "$UPGRADE_STOPPED" ]; then
        echo "아직 서비스를 멈추지 않아 이전 판본이 그대로 실행 중입니다. 원인을 고친 뒤 ./mint.sh upgrade를 다시 실행하십시오." >&2
    else
        echo "서비스가 멈춘 상태일 수 있습니다. 원인을 고친 뒤 ./mint.sh upgrade를 다시 실행하십시오." >&2
        [ -z "$BACKUP_DIR" ] || echo "이 업그레이드 전의 백업: $BACKUP_DIR" >&2
    fi
}

cmd_upgrade() {
    local dry=0 entry number=0 total=${#UPGRADE_STEPS[@]}
    case "${1:-}" in
        "") ;;
        --dry-run) dry=1 ;;
        *) fail "사용법: ./mint.sh upgrade [--dry-run]" ;;
    esac
    if [ "$dry" -eq 1 ]; then
        [ -f .env ] || fail ".env가 없습니다. .env.example을 복사해 값을 채우십시오."
        echo "업그레이드 계획(아무것도 바꾸지 않았습니다):"
        for entry in "${UPGRADE_STEPS[@]}"; do
            number=$((number + 1))
            echo "  $number. ${entry%%|*}"
        done
        return 0
    fi
    require_env
    trap upgrade_exit EXIT
    for entry in "${UPGRADE_STEPS[@]}"; do
        number=$((number + 1))
        UPGRADE_STEP="[$number/$total] ${entry%%|*}"
        echo "$UPGRADE_STEP"
        "${entry##*|}"
    done
    UPGRADE_STEP=""
    register_heal
    echo "업그레이드했습니다.${BACKUP_DIR:+ 백업: $BACKUP_DIR}"
}

case "${1:-}" in
    up|upgrade|restore|heal|rotate-kit-key) load_kit_issuer_key ;;
esac

case "${1:-}" in
    up) cmd_up ;;
    status) cmd_status ;;
    backup) cmd_backup ;;
    restore) shift; cmd_restore "$@" ;;
    bootstrap) shift; cmd_bootstrap "$@" ;;
    password) shift; cmd_password "$@" ;;
    upgrade) shift; cmd_upgrade "$@" ;;
    heal) cmd_heal ;;
    rotate-kit-key) shift; cmd_rotate_kit_key "$@" ;;
    cli) shift; require_env
        case " $* " in
            *" --save-token"*) cli_save_token "$@" ;;
            *" --key-file"*) cli_key_file "$@" ;;
            *" password-reset"*) env "MINT_LITELLM_ADMIN_KEY=$(env_value LITELLM_MASTER_KEY)"                 "${COMPOSE[@]}" run --rm -e MINT_LITELLM_ADMIN_KEY ${MINT_LITELLM_KEY:+-e MINT_LITELLM_KEY} control "$@" ;;
            *) cli "$@" ;;
        esac ;;
    *) fail "사용법: ./mint.sh up | status | bootstrap <이름> <사용자> | password <사용자> | backup | restore <백업 폴더> | upgrade [--dry-run] | heal | rotate-kit-key [--finish] | cli <명령...>" ;;
esac
