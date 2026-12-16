#!/usr/bin/env bash
# 수동·예약 백업은 검증을 마친 폴더만 게시한다. 예약 실행은 매분 요청을 확인한다.
root="${BACKUP_DIR:-/backups}"
keep="${BACKUP_KEEP:-7}"
retry_at=0

if [[ ${1:-} == once ]]; then
    set -euo pipefail
    umask 077
    source_dir="${BACKUP_SOURCE:-/snapshot}"
    stamp="${2:-$(date -u +%Y%m%dT%H%M%SZ)}"
    [[ $stamp =~ ^[0-9]{8}T[0-9]{6}Z$ ]]
    dir=$(mktemp -d -p "$root")
    trap 'rm -rf -- "$dir"' EXIT
    mkdir "$dir/state" "$dir/state/packs"
    printf '%s\n' "${MINT_INSTANCE_ID:-default}" > "$dir/instance"
    # DB로 재적재된 직후 파일이 사라져도 보존한다. 중복은 사건 키로 걸러진다.
    cp -R -- "$source_dir/buffer" "$dir/state/"
    rm -f -- "$dir/state/buffer/.lock"
    for db in mint litellm; do
        pg_dump -h postgres -U postgres -d "$db" > "$dir/$db.sql"
    done
    cp -- "$source_dir/bundles/mint.tar.gz" "$dir/"
    cp -- "$source_dir/config/litellm.config.yaml" "$dir/"
    cp -R -- "$source_dir/export" "$source_dir/policy-overrides" "$dir/state/"
    # 작업 실행기가 작성 중인 숨김 폴더는 아직 게시된 실행 묶음이 아니다.
    test -d "$source_dir/packs"
    find "$source_dir/packs" -mindepth 1 -maxdepth 1 ! -name '.*' \
        -exec cp -R --target-directory="$dir/state/packs" -- {} +
    (
        cd "$dir"
        for file in mint.sql litellm.sql mint.tar.gz litellm.config.yaml; do
            test -s "$file"
        done
        test -z "$(find state ! -type f ! -type d -print -quit)"
        find instance mint.sql litellm.sql mint.tar.gz litellm.config.yaml state -type f -print0 \
            | LC_ALL=C sort -z | xargs -0 sha256sum -b -- > SHA256SUMS
        # 줄바꿈이나 역슬래시가 든 이름은 다른 환경에서 다르게 해석될 수 있다.
        ! grep -q '^\\' SHA256SUMS || exit 1
        sha256sum -c --status SHA256SUMS
    )
    # 운영자 소유로 두고 콘솔 그룹에는 두 덤프만 읽도록 연다.
    if [ "$(id -u)" = 0 ]; then
        chown -R "$(stat -c %u "$root"):65532" "$dir"
    fi
    chmod 750 "$dir"
    chmod 640 "$dir/mint.sql" "$dir/litellm.sql"
    # 콘솔이 읽는 UTC 이름을 유지한다. 동시 게시도 기존 폴더를 덮지 않는다.
    while :; do
        if mv -nT -- "$dir" "$root/$stamp" && [[ ! -d $dir ]]; then
            trap - EXIT
            printf '%s\n' "$stamp"
            exit 0
        fi
        # mv -n은 이름 충돌 때 성공을 반환하기도 한다. 다른 오류는 재시도하지 않는다.
        [[ -e "$root/$stamp" || -L "$root/$stamp" ]] || exit 1
        moment="${stamp:0:8} ${stamp:9:2}:${stamp:11:2}:${stamp:13:2}"
        stamp=$(date -u -d "$moment UTC + 1 second" +%Y%m%dT%H%M%SZ)
    done
fi

requested() {
    psql -h postgres -U postgres -d mint -tAc \
        "SELECT coalesce(extract(epoch FROM max(marked_at))::bigint, 0) FROM mint.setup_marks WHERE mark = 'backup_requested'" \
        2>/dev/null || echo 0
}
while :; do
    newest=$(ls -1d "$root"/[0-9]*T*Z 2>/dev/null | sort | tail -n 1)
    last=0
    [ -n "$newest" ] && last=$(stat -c %Y "$newest")
    now=$(date +%s)
    asked=$(requested)
    if [ "$asked" -gt "$last" ] && [ "$asked" -gt "$retry_at" ] \
        || { [ $((now - last)) -ge 86400 ] && [ "$now" -ge "$retry_at" ]; }; then
        if bash "$0" once; then
            [[ $keep =~ ^[1-9][0-9]*$ ]] || keep=7
            find "$root" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*T*Z' -print0 \
                | sort -z | head -z -n "-$keep" | xargs -0 -r rm -rf --
        else
            retry_at=$((now + 3600))
            echo "백업에 실패했습니다. 한 시간 뒤 다시 시도합니다." >&2
        fi
    fi
    sleep 60 || exit 0
done
