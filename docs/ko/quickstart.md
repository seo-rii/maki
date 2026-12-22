# 첫 번째 암호화 볼륨 만들기

Debian 12 또는 RHEL 9 계열의 시험 VM에 `demo`라는 8 GiB 볼륨을 만들고 그 안에 XFS 파일시스템을 준비합니다. 볼륨 준비는 명령 두 개(`maki volume setup`, `maki-attach provision`)로 끝납니다. 성공 기준은 **파일 하나를 쓴 뒤 볼륨과 데몬을 완전히 정지하고, 다시 시작해 같은 내용을 읽는 것**입니다. 암호화는 호스트 안의 AES-256-GCM-SIV 공급자가 담당합니다.

## 1. 시험 호스트와 패키지 준비

다른 데이터나 워크로드가 없는 폐기 가능한 64비트 VM을 쓰세요. systemd, 커널 NBD 모듈, Bash와 root 권한이 필요하며 `/var/lib/maki` 아래에는 최소 10 GiB의 여유 공간이 있어야 합니다.

자동 테스트에서는 SELinux가 Enforcing 모드인 Rocky Linux 9 VM에서 RPM 설치와 볼륨 연결을 확인합니다. RHEL 9 자체에서는 아직 시험하지 않았고 RHEL 8은 지원하지 않습니다. 어느 환경도 운영 배포 승인을 받지 않았습니다. [지원 범위](../deployment/support-matrix.md#host-platform)

프로젝트의 [릴리스 목록](https://github.com/seo-rii/maki/releases)에서 아래 표에 맞는 **패키지 하나**와 같은 릴리스의 `SHA256SUMS`를 빈 디렉터리에 받으세요. 릴리스 후보에는 서명이 없으므로 파일 출처도 확인하세요.

| 시험 VM | 받을 파일 | 설치 전 확인 |
|---|---|---|
| [Debian 12 amd64](../getting-started/installation-debian.md) | `maki-*-debian12-amd64.deb` | `apt update`로 패키지 목록을 갱신하세요. |
| [RHEL 9 계열 x86_64](../getting-started/installation-rhel.md) | `maki-*-el9-x86_64.rpm` | `dnf repolist`에서 BaseOS와 AppStream이 활성화되어 있는지 확인하세요. |

RHEL 9 계열에서는 Maki RPM이 `nbdkit-server`를 의존성으로 설치합니다. `nbdkit` 메타패키지나 `nbdkit-selinux`와는 함께 설치할 수 없습니다. 해당 패키지가 필요한 호스트라면 별도의 시험 VM을 쓰세요. [SELinux와 패키지 충돌](../getting-started/installation-rhel.md#selinux)

두 파일이 있는 디렉터리에서 root Bash로 다음 블록을 실행합니다. 체크섬이 일치하면 Maki를 설치합니다.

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
    *.deb) apt install "./${packages[0]}" ;;
    *.rpm) dnf install "./${packages[0]}" ;;
  esac
  modprobe nbd
  systemd-analyze verify maki@demo.service maki-attach@demo.service \
    maki-recover@demo.service maki-workload@demo.target
)
```

마지막 명령이 성공하면 두 배포판 모두 아래 절차로 진행합니다. `modprobe nbd`가 실패하면 현재 커널에 NBD 모듈이 있는지 확인하세요. 패키지를 직접 빌드하거나 재부팅 후 모듈을 자동으로 로드하려면 위 표의 배포판별 설치 안내를 따르세요.

이제부터 **시험 VM 안의 root Bash**에서 진행합니다. 데모에는 비어 있는 NBD 장치 하나(준비 명령이 가장 낮은 번호의 빈 장치를 직접 고릅니다), 사용하지 않는 볼륨 그룹 이름 `vg_maki_demo`, 아직 존재하지 않는 마운트 지점 `/srv/demo`가 필요합니다. 우선 다음 표시를 확인합니다.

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
                /etc/maki/attach/demo.toml /etc/maki/attach/demo.provision \
                /etc/maki/attach/demo.bootstrap /var/lib/maki/demo /srv/demo; do
        if [[ -e "$path" || -L "$path" ]]; then
            printf '이미 존재하는 경로: %s\n' "$path" >&2
            exit 1
        fi
    done
)
```

## 2. 볼륨 만들기

볼륨은 디스크 전체를 차지하지 않습니다. `/var/lib/maki/demo` 안의 일반 파일로 저장됩니다. `/var/lib/maki`가 있는 파일시스템을 그대로 쓰려면 아래 예시를 건너뛰고 바로 `maki volume setup`을 실행하세요.

전용 파티션에 두려면 먼저 그 파티션에 파일시스템을 만들고 `/var/lib/maki/demo`에 마운트하세요. 장치 이름은 예시이며, `mkfs.ext4`는 지정한 파티션의 내용을 지웁니다.

```text
mkfs.ext4 /dev/disk/by-partlabel/maki-demo
install -d -m 0700 /var/lib/maki/demo
mount /dev/disk/by-partlabel/maki-demo /var/lib/maki/demo
```

재부팅 후에도 마운트되도록 `/etc/fstab`에 항목을 추가하세요. [전용 파티션에 볼륨 두기](../getting-started/first-volume.md#keeping-the-volume-on-a-partition-of-its-own)

이제 명령 하나가 키, 설정, 저장 디렉터리, 볼륨을 모두 만듭니다. 전용 파티션을 쓰든 안 쓰든 같습니다.

```bash
maki volume setup demo --size 8GiB
```

| 만들어지는 것 | 내용 |
|---|---|
| `/etc/maki/secrets/demo.token` | 운영체제 난수로 만든 32바이트 AES 키입니다(`root`, 권한 `0400`). 데몬 유닛이 systemd 자격 증명 `crypto-token`으로 읽습니다. 키 내용은 화면에 출력하지 않습니다. |
| `/etc/maki/volumes/demo.toml` | 볼륨 설정입니다(`root:maki`, 권한 `0640`). 호스트 안의 AES-256-GCM-SIV 공급자, 4096바이트 블록, 8 GiB 장치로 설정합니다. [설정 안내](./configuration.md) |
| `/var/lib/maki/demo` | 암호화된 볼륨 데이터를 보관하는 디렉터리입니다. 서비스 계정 `maki`가 소유합니다. |

`--size`는 볼륨이 내보내는 블록 장치의 크기이며 생성 후에는 바꿀 수 없습니다. 이 명령은 기존 파일을 덮어쓰지 않습니다. 키나 설정이 이미 있거나, 저장 디렉터리에 새 파일시스템의 `lost+found` 외에 다른 것이 있으면 아무것도 바꾸지 않고 멈춥니다. 도중에 실패하면 무엇이 남았고 어떻게 이어 가는지 메시지로 알려 줍니다. 오류를 넘기려고 키를 지우거나 재생성하지 마세요.

`volume setup`은 새 볼륨의 메타데이터도 암호화합니다. Maki는 위 키에서 메타데이터용 키를 별도로 파생합니다. 데몬은 systemd 자격 증명을 사용하고, 아래의 `volume inspect`와 `check`는 root 권한으로 키 파일을 직접 읽습니다. 기존 볼륨은 자동 변환되지 않습니다.

같은 볼륨을 다시 열 때도 같은 키가 필요합니다. 보관할 데이터라면 키와 볼륨 데이터를 분리하여 백업하세요. [백업·제거 안내](./backup-removal.md)

```bash
cat /etc/maki/volumes/demo.toml &&
    maki volume inspect /etc/maki/volumes/demo.toml &&
    maki check /etc/maki/volumes/demo.toml
```

첫 명령은 `volume setup`이 작성한 설정을 그대로 보여 줍니다.

```toml
# Written by `maki volume setup demo`. docs/configuration.md describes every
# section and the settings left at their defaults here.
config_schema_version = 1

[volume]
name = "demo"
# The size of the exported block device (8589934592 bytes); fixed at creation.
max_virtual_size = "8GiB"
device_block_size = 4096
crypto_unit_size = 4096
shard_logical_size = "1GiB"

[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
# The key arrives as the systemd credential `crypto-token`, which
# maki@demo.service loads from /etc/maki/secrets/demo.token.
key = { source = "credential", name = "crypto-token" }

[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384

[backing]
root = "/var/lib/maki/demo"
metadata_key = { source = "credential", name = "crypto-token" }
offline_metadata_key = { source = "file", name = "/etc/maki/secrets/demo.token" }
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
```

`inspect`에 나온 **볼륨 UUID**를 확인해 두세요. 지금은 Maki 볼륨만 생성되었고 내부 블록 장치는 비어 있습니다. 다른 암호화 공급자나 블록 크기를 쓰려면 설정을 직접 작성해 [수동으로 볼륨을 생성](../getting-started/first-volume.md#creating-a-volume-by-hand)하세요.

## 3. 빈 장치에 LVM과 XFS를 한 번만 준비하기

RHEL 9 계열에서는 NBD 장치를 LVM 장치 목록(`/etc/lvm/devices/system.devices`)에 추가하지 마세요. `maki-attach`는 직접 확인한 장치를 `--devices`로 지정합니다. [LVM 장치 목록](../getting-started/installation-rhel.md#the-lvm-devices-file)

```bash
maki-attach provision --volume demo
```

이 명령은 데몬을 시작해 빈 NBD 장치에 볼륨을 연결하고, 장치가 비어 있는지 확인한 뒤 PV, 볼륨 그룹 `vg_maki_demo`, 논리 볼륨 `data`, XFS를 만듭니다. 이어서 볼륨 UUID를 식별 파일 `.maki-sentinel`에 기록하고, 연결을 모두 해제한 다음 `/etc/maki/attach/demo.toml`을 작성합니다. 실행하는 명령은 하나씩 출력됩니다. 미리 보려면 `maki-attach provision --volume demo --plan`을 실행하세요. 작업 중 다른 터미널에서 LVM이나 NBD 설정을 바꾸지 마세요.

성공하면 마지막에 `created /etc/maki/attach/demo.toml`이 출력됩니다. 생성된 설정은 Maki 볼륨, LVM, XFS의 UUID를 고정합니다. `volume_uuid`가 앞서 확인한 값인지 보고 다음 계획을 검토하세요.

```bash
cat /etc/maki/attach/demo.toml &&
    maki-attach attach --volume demo --plan
```

실패하면 마지막 메시지가 다음 행동을 알려 줍니다. 대부분은 연결을 스스로 해제하고 멈추므로 원인을 해결한 뒤 같은 명령을 다시 실행하면 됩니다. 장치에 쓰기를 시작한 뒤 멈췄다면 빈 볼륨을 다시 만든 후 실행하라는 안내가 나옵니다. 해제하지 못하고 멈췄다면 `/etc/maki/attach/demo.provision` 기록이 남습니다. 그 파일과 현재 상태를 보존하고 같은 명령을 다시 실행하세요. 포맷 명령을 직접 실행하지 마세요. [준비 작업 중단 시 복구](../getting-started/first-volume.md#recovering-from-a-failed-provisioning)

## 4. 시작하고 파일 하나 쓰기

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
printf '%s\n' 'hello from maki' > /srv/demo/hello.txt
sync
maki status /etc/maki/volumes/demo.toml
)
```

`findmnt`에서 `/srv/demo`와 XFS를, `.maki-sentinel`에서 앞서 확인한 볼륨 UUID를, `status`에서 `state: ready`를 확인하세요. 식별 파일은 준비 단계에서 이미 만들어졌으므로 시작할 때마다 기존 값을 검사합니다.

## 5. 완전히 정지하고 다시 읽기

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
