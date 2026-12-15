# 첫 번째 암호화 볼륨 만들기

Debian 12 또는 RHEL 9 계열의 시험 VM에 `demo`라는 8 GiB 볼륨을 만들고 그 안에 6 GiB XFS 파일시스템을 준비합니다. 성공 기준은 **파일 하나를 쓴 뒤 볼륨과 데몬을 완전히 정지하고, 다시 시작해 같은 내용을 읽는 것**입니다. 암호화는 호스트 안의 AES-256-GCM-SIV 공급자가 담당합니다.

## 1. 시험 호스트와 패키지 준비

다른 데이터나 워크로드가 없는 폐기 가능한 64비트 VM을 쓰세요. systemd, 커널 NBD 모듈, Bash와 root 권한이 필요하며 `/var/lib/maki` 아래에는 최소 10 GiB의 여유 공간이 있어야 합니다.

자동 테스트에서는 SELinux가 Enforcing 모드인 Rocky Linux 9 VM에서 RPM 설치와 볼륨 연결을 확인합니다. RHEL 9 자체에서는 아직 시험하지 않았고 RHEL 8은 지원하지 않습니다. 어느 환경도 운영 배포 승인을 받지 않았습니다. [지원 범위](../deployment/support-matrix.md#host-platform)

프로젝트의 [릴리스 목록](https://github.com/seo-rii/maki/releases)에서 아래 표에 맞는 **패키지 하나**와 같은 릴리스의 `SHA256SUMS`를 빈 디렉터리에 받으세요. 릴리스 후보에는 서명이 없으므로 파일 출처도 확인하세요.

| 시험 VM | 받을 파일 | 설치 전 확인 |
|---|---|---|
| [Debian 12 amd64](../getting-started/installation-debian.md) | `maki-*-debian12-amd64.deb` | `apt update`로 패키지 목록을 갱신하세요. |
| [RHEL 9 계열 x86_64](../getting-started/installation-rhel.md) | `maki-*-el9-x86_64.rpm` | `dnf repolist`에서 BaseOS와 AppStream이 활성화되어 있는지 확인하세요. |

RHEL 9 계열에서는 Maki RPM이 `nbdkit-server`를 의존성으로 설치합니다. `nbdkit` 메타패키지나 `nbdkit-selinux`와는 함께 설치할 수 없습니다. 해당 패키지가 필요한 호스트라면 별도의 시험 VM을 쓰세요. [SELinux와 패키지 충돌](../getting-started/installation-rhel.md#selinux)

두 파일이 있는 디렉터리에서 root Bash로 다음 블록을 실행합니다. 체크섬이 일치하면 Maki와 키 생성에 필요한 Python 3을 설치합니다.

```bash
(
  set -euo pipefail
  shopt -s nullglob
  packages=(maki-*-debian12-amd64.deb maki-*-el9-x86_64.rpm)
  if (( ${#packages[@]} != 1 )); then
    echo '호스트에 맞는 패키지 하나와 같은 릴리스의 SHA256SUMS를 준비하세요.' >&2
    exit 1
  fi
  checksum=$(sha256sum -- "${packages[0]}")
  grep -Fx -- "$checksum" SHA256SUMS
  case "${packages[0]}" in
    *.deb) apt install "./${packages[0]}" python3 ;;
    *.rpm) dnf install "./${packages[0]}" python3 ;;
  esac
  modprobe nbd
  systemd-analyze verify maki@demo.service maki-attach@demo.service \
    maki-recover@demo.service maki-workload@demo.target
)
```

마지막 명령이 성공하면 두 배포판 모두 아래 절차로 진행합니다. `modprobe nbd`가 실패하면 현재 커널에 NBD 모듈이 있는지 확인하세요. 패키지를 직접 빌드하거나 재부팅 후 모듈을 자동으로 로드하려면 위 표의 배포판별 설치 안내를 따르세요.

이제부터 **시험 VM 안의 root Bash**에서 진행합니다. 데모에는 사용 중인 연결이 없는 `/dev/nbd0`, 사용하지 않는 볼륨 그룹 이름 `vg_maki_demo`, 아직 존재하지 않는 마운트 지점 `/srv/demo`가 필요합니다. 호스트의 디스크를 `/dev/nbd0` 대신 넣지 마세요. 우선 다음 표시를 확인합니다.

```bash
id -u
df -h /var/lib/maki
lsblk -o NAME,SIZE,TYPE,MOUNTPOINTS
```

`id -u`는 `0`이어야 합니다. 아래 확인이 실패하면 출력된 경로가 이전 실습이나 다른 볼륨의 것인지 확인하세요. 기존 파일을 지운 뒤 다시 시작하면 키나 복구 기록을 잃을 수 있습니다. 블록마다 성공한 뒤 다음 단계로 넘어갑니다.

```bash
(
    set -eu
    test "$(id -u)" = 0
    test -b /dev/nbd0
    for path in /etc/maki/secrets/demo.token /etc/maki/volumes/demo.toml \
                /etc/maki/attach/demo.toml /etc/maki/attach/demo.bootstrap \
                /etc/maki/attach/demo.bootstrap.next /var/lib/maki/demo /srv/demo; do
        if [[ -e "$path" || -L "$path" ]]; then
            printf '이미 존재하는 경로: %s\n' "$path" >&2
            exit 1
        fi
    done
)
```

## 2. 데모 전용 키 만들기

데몬 유닛은 `/etc/maki/secrets/demo.token`을 systemd 자격 증명 `crypto-token`으로 읽습니다. 이 파일의 32바이트가 실제 암호화 키입니다. 아래 블록은 완성한 키를 한 번만 게시하며 이름이 이미 있으면 실패합니다. 키 내용은 화면에 출력하지 않습니다.

```bash
bash <<'BASH'
set -euo pipefail
umask 077
install -d -m 0700 -o root -g root /etc/maki/secrets
python3 - <<'PY'
import os
import tempfile

directory = "/etc/maki/secrets"
directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    with tempfile.NamedTemporaryFile(dir=directory, prefix=".maki-key-") as key:
        os.fchmod(key.fileno(), 0o400)
        key.write(os.urandom(32))
        key.flush()
        os.fsync(key.fileno())
        os.link(key.name, directory + "/demo.token", follow_symlinks=False)
    os.fsync(directory_fd)
finally:
    os.close(directory_fd)
PY
BASH
```

같은 볼륨을 다시 열 때도 같은 키가 필요합니다. 보관할 데이터라면 키와 볼륨 데이터를 분리하여 백업하세요. 이 단계에서 키가 이미 존재한다는 오류가 나면 키를 재생성하지 마세요. [백업·제거 안내](./backup-removal.md)

## 3. 설정을 설치하고 볼륨 생성하기

설정은 `/etc/maki/volumes/demo.toml`에 `root:maki`, 권한 `0640`으로 둡니다. `backing.root`는 호스트가 암호화된 볼륨 데이터를 보관하는 디렉터리입니다. 나중에 파일을 쓸 곳은 XFS가 마운트되는 `/srv/demo`입니다. 다음 블록은 완성된 설정을 기존 파일 위에 덮어쓰지 않습니다. [설정 안내](./configuration.md)

```bash
(
set -euo pipefail
tmp=$(mktemp /etc/maki/volumes/.demo.toml.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp" <<'TOML'
config_schema_version = 1

[volume]
name = "demo"
max_virtual_size = "8GiB"
device_block_size = 4096
crypto_unit_size = 4096
shard_logical_size = "1GiB"

[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
key = { source = "credential", name = "crypto-token" }

[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384

[backing]
root = "/var/lib/maki/demo"
journal_segment_size = "64MiB"
journal_max_bytes = "512MiB"
checkpoint_reserve_bytes = "512MiB"
journal_emergency_reserve_bytes = "256MiB"

[nbd]
socket = "/run/maki/demo/nbd.sock"
device_block_size = 4096

[control]
socket = "/run/maki-control/demo/control.sock"
group = "maki-admin"
TOML
chown root:maki "$tmp"
chmod 0640 "$tmp"
ln -T -- "$tmp" /etc/maki/volumes/demo.toml
)
```

디렉터리는 root가 준비하고, 이후 파일을 계속 소유할 서비스 계정 `maki`로 생성 명령을 실행합니다.

```bash
install -d -o maki -g maki -m 0700 /var/lib/maki/demo &&
    runuser -u maki -- maki volume create /etc/maki/volumes/demo.toml &&
    maki volume inspect /etc/maki/volumes/demo.toml &&
    maki check /etc/maki/volumes/demo.toml
```

`inspect`에 나온 **볼륨 UUID**를 기록하세요. 다음 단계에서 장치의 신원을 확인할 값입니다. 지금은 Maki 볼륨만 생성되었고 내부 블록 장치는 비어 있습니다.

## 4. 빈 장치에 LVM과 XFS를 한 번만 준비하기

RHEL 9 계열에서는 `/dev/nbd0`을 LVM 장치 목록(`/etc/lvm/devices/system.devices`)에 추가하지 마세요. 준비 스크립트와 `maki-attach`는 직접 확인한 장치를 `--devices`로 지정합니다. [LVM 장치 목록](../getting-started/installation-rhel.md#the-lvm-devices-file)

[첫 볼륨 준비 문서의 1단계](../getting-started/first-volume.md#1-provision-and-record-the-layout)로 가서 **Bash 블록 전체를 그대로 한 번 실행**하세요. 이 데모에서는 기본값 `demo`, `/dev/nbd0`, `vg_maki_demo/data`, `/srv/demo`를 그대로 씁니다. 작업 중 다른 터미널에서 LVM이나 NBD 설정을 바꾸지 마세요. 이 단계는 빈 장치의 신원과 크기를 검사한 뒤 파일시스템을 실제로 생성합니다.

성공 신호는 `Created /etc/maki/attach/demo.toml; review it before starting the lifecycle.`입니다. 이 메시지를 확인하면 여기로 돌아오세요. 생성된 설정은 Maki 볼륨, LVM, XFS의 UUID를 고정합니다. `volume_uuid`가 앞서 기록한 값인지 확인하고 다음 계획을 검토하세요.

```bash
cat /etc/maki/attach/demo.toml &&
    maki-attach attach --volume demo --plan
```

도중에 멈췄고 `/etc/maki/attach/demo.bootstrap` 기록이 보이면 그 파일과 현재 상태를 보존하세요. 기록에 따라 같은 블록을 이어서 실행할 수 있는 조건과, 수동 확인이 필요한 경우가 나뉩니다. 포맷 명령 한 줄만 골라 재실행하지 마세요. [준비 작업 중단 시 복구](../getting-started/first-volume.md#recovering-from-a-failed-bootstrap)

## 5. 시작하고 파일 하나 쓰기

`maki-workload@demo.target`을 시작하면 데몬, 장치 연결, 파일시스템 마운트가 순서에 맞게 진행됩니다. 아래 블록은 `verify`가 볼륨 신원을 확인한 뒤에만 테스트 파일을 씁니다.

```bash
(
set -euo pipefail
systemctl start maki-workload@demo.target
systemctl is-active --quiet maki@demo.service
systemctl is-active --quiet maki-attach@demo.service
maki-attach verify --volume demo
findmnt /srv/demo
cat /srv/demo/.maki-sentinel
sed -i 's/^init_sentinel = true/init_sentinel = false/' /etc/maki/attach/demo.toml
printf '%s\n' 'hello from maki' > /srv/demo/hello.txt
sync
maki status /etc/maki/volumes/demo.toml
)
```

`findmnt`에서 `/srv/demo`와 XFS를, `.maki-sentinel`에서 앞서 확인한 볼륨 UUID를, `status`에서 `state: ready`를 확인하세요. 첫 시작에 만든 식별 파일은 다음 시작부터 기존 값을 검사하도록 `init_sentinel`을 껐습니다.

## 6. 완전히 정지하고 다시 읽기

열어 둔 테스트 파일을 닫고 모든 셸에서 `/srv/demo` 밖으로 이동하세요. 이 데모의 단일 LV에서는 먼저 마운트를 해제하고, `drain`으로 체크포인트 완료 응답을 받은 뒤 타깃을 정지합니다. `umount`가 사용 중이라고 하면 그 파일이나 작업 디렉터리를 점유한 프로그램을 먼저 확인하세요.

```bash
(
set -euo pipefail
cd /
maki-attach verify --volume demo
umount -- /srv/demo
maki drain /etc/maki/volumes/demo.toml
systemctl stop maki-workload@demo.target

wait_stopped() {
    local unit state pending deadline=$((SECONDS + 600))
    while :; do
        pending=
        for unit in "$@"; do
            state=$(systemctl show -P ActiveState "$unit") || return 1
            if [ "$state" = failed ]; then
                printf '%s: %s\n' "$unit" "$state" >&2
                return 1
            fi
            if [ "$state" != inactive ]; then pending="$unit ($state)"; fi
        done
        [ -n "$pending" ] || return 0
        if (( SECONDS >= deadline )); then
            printf '정지 대기 시간 초과: %s\n' "$pending" >&2
            return 1
        fi
        sleep 1
    done
}
wait_stopped maki-attach@demo.service maki@demo.service
if mountpoint -- /srv/demo; then
    echo '/srv/demo가 여전히 마운트되어 있습니다.' >&2
    exit 1
else
    [[ $? -eq 32 ]] || exit 1
fi
maki check /etc/maki/volumes/demo.toml --deep
)
```

`drain`이 체크포인트 시퀀스를 반환하고 두 유닛이 모두 `inactive`가 된 뒤에 오프라인 깊은 검사가 실행됩니다. 새로 만든 이 볼륨에서는 `deep check verdict: clean`을 확인하세요. 검사가 실패하거나 다른 판정이 나오면 상태와 출력을 보존하고 [복구 안내](./recovery.md)를 확인하세요.

```bash
systemctl start maki-workload@demo.target &&
    maki-attach verify --volume demo &&
    grep -Fx -- 'hello from maki' /srv/demo/hello.txt
```

마지막 줄에 `hello from maki`가 출력되면 정지 전 쓴 파일을 다시 마운트한 볼륨에서 읽은 것입니다. 현재 볼륨은 실행 중이며 자동 시작은 설정하지 않았습니다. 정지 상태로 두려면 이 절의 정지 블록을 다시 실행하세요. 시험 데이터를 정리하려면 [백업·제거 안내](./backup-removal.md)를 따르세요.
