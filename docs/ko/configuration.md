# Maki 볼륨 설정하기

처음 한 볼륨을 만들어 보고 싶다면 [빠른 시작](quickstart.md)의 `demo` 절차를 따라가세요. 이 문서는 기본 Linux 패키지를 설치한 호스트에서 **새 볼륨의 설정값을 고르고 검토하는 방법**을 설명합니다. 예시는 로컬 키로 암호화하는 `postgres` 볼륨입니다. 이미 운용 중인 볼륨은 그 볼륨의 설정·키·UUID를 기준으로 작업하세요.

## 어느 파일을 누가 읽는가

| 파일 또는 유닛 | 하는 일 |
|---|---|
| `/etc/maki/volumes/postgres.toml` | `maki@postgres.service`가 읽습니다. 암호화 공급자, 데이터를 보관할 경로, 내보낼 장치의 크기와 소켓을 정합니다. 기본 패키지의 권한은 `root:maki 0640`입니다. |
| `/etc/maki/secrets/postgres.token` | 기본 유닛에서 systemd가 읽어 데몬에 `crypto-token`이라는 이름으로 전달합니다. 로컬 AES 공급자에서는 이 파일의 내용이 실제 암호화 키입니다. |
| `/etc/maki/attach/postgres.toml` | root로 실행되는 `maki-attach@postgres.service`가 읽습니다. 예상하는 볼륨·LVM·XFS의 식별자와 마운트 위치를 정합니다. 권한은 `root:root 0600`입니다. |
| `maki-workload@postgres.target` | 데몬 기동, NBD 연결, LVM 활성화, XFS 마운트, 등록한 애플리케이션 기동을 의존성 순서에 따라 묶습니다. 중지할 때는 애플리케이션이 먼저 종료됩니다. |

경로도 용도가 다릅니다. `/var/lib/maki/postgres`에는 데몬이 관리하는 암호문과 저널이 들어갑니다. `/run/maki/postgres/nbd.sock`은 장치를 연결하는 소켓이고, `/run/maki-control/postgres/control.sock`은 상태 조회와 관리 명령을 받습니다. 애플리케이션이 파일을 쓰는 곳은 XFS가 마운트된 `/srv/postgres`입니다. [유닛 정의](../../packaging/systemd/) · [PostgreSQL 배포 절차](../deployment/postgres.md)

## 1. 배포할 버전의 샘플로 초안 만들기

아래 예시는 패키지가 설치된 호스트에서 root로 실행합니다. 패키지와 같은 버전의 Maki 소스 디렉터리에서 시작하세요. 새 임시 디렉터리에 **완전한 TOML 파일**이 생깁니다. 출력된 경로의 파일을 편집하세요.

```bash
draft_dir=$(mktemp -d) &&
  cp examples/postgres-local/volume.toml "$draft_dir/postgres.toml" &&
  printf '%s\n' "$draft_dir/postgres.toml"
```

| 결정할 값 | 샘플 값과 선택 기준 |
|---|---|
| 볼륨 이름과 경로 | 샘플 이름은 `postgres`입니다. 다른 이름이라면 TOML의 `volume.name`, backing 경로, NBD·제어 소켓, 설정 파일명과 `@` 뒤 인스턴스 이름을 함께 맞추세요. 이름은 영문자·숫자·`_`·`-` 1~64바이트이고 첫 글자에 `-`를 쓸 수 없습니다. |
| 내보낼 크기 | `volume.max_virtual_size = "1TiB"`는 커널에 보이는 장치의 최대 크기입니다. 생성 뒤 고정되므로 예상 데이터 증가량을 반영하세요. 이 한도 안에서 LV와 XFS를 늘릴 수 있습니다. backing에는 기록할 데이터의 슬롯, 할당 맵, 저널, 파일시스템 여유 공간이 필요합니다. 생성 후 `volume inspect`가 전체 슬롯을 채웠을 때의 크기를 보여 줍니다. |
| 블록과 암호화 단위 | 샘플에서 `volume.device_block_size`, `volume.crypto_unit_size`, `nbd.device_block_size`는 모두 정수 `4096`입니다. `crypto.capabilities.supported_plaintext_sizes = [4096]`이 이 단위를 지원합니다. 기본값에서 벗어나면 공급자의 암호문 크기 상한과 NBD 요청 예산도 함께 검토하세요. |
| 공급자와 키 | 샘플은 `local-aes-gcm-siv`, 정책 `local-aead`, 호환 ID `local-aes-gcm-siv-v1`입니다. `[crypto]` 안의 `key = { source = "credential", name = "crypto-token" }`는 systemd가 전달할 자격증명의 이름입니다. 실제 키는 별도로 준비합니다. |
| 저널과 남겨 둘 공간 | 샘플은 `backing.journal_max_bytes = "4GiB"`, `checkpoint_reserve_bytes = "4GiB"`, `journal_emergency_reserve_bytes = "1GiB"`입니다. 뒤의 두 값은 쓰기 승인 시 남겨 둘 공간입니다. `limits.max_overlay_bytes`는 메모리에 보관할 저널 데이터의 한도입니다. 작은 시험 호스트에는 작은 볼륨을 전제로 한 빠른 시작의 설정 세트가 적합합니다. |
| 캐시 | 샘플은 자체 버퍼 캐시가 있는 PostgreSQL을 위해 `cache.mode = "off"`를 사용합니다. 복호화한 데이터를 메모리에 재사용하려면 `"read"`를 선택하고 `cache.max_bytes`와 `cache.ttl`을 정하세요. |

첫 TOML 섹션보다 앞에 `config_schema_version = 1`을 둡니다. `"1GiB"` 같은 단위 문자열은 용량 한도에 쓸 수 있습니다. 위의 블록 크기와 암호화 단위는 따옴표 없는 바이트 정수로, TTL은 `"30s"`처럼 단위가 있는 문자열로 적으세요. [원본 TOML](../../examples/postgres-local/volume.toml) · [설정 키·형식·기본값](../configuration.md#key-reference) · [용량 산정](../configuration.md#capacity-and-limits)

## 2. 키와 설정 파일 준비하기

기본 서비스 유닛의 `LoadCredential=crypto-token:/etc/maki/secrets/%i.token`에서 `%i`는 인스턴스 이름입니다. `postgres`이면 root가 `/etc/maki/secrets/postgres.token`을 준비합니다. 키는 무작위 32바이트 또는 이를 표현한 64자리 16진수입니다. 새 키는 `maki key generate /etc/maki/secrets/postgres.token`으로 만드세요. 이 명령은 기존 파일이 있으면 중단하고 새 파일을 `0400`으로 게시합니다. 기존 키가 발견되면 그 키가 어느 볼륨의 것인지 먼저 확인합니다. 키는 backing과 분리해서 백업하세요. [키 생성 절차](../deployment/postgres.md#3-credential)

다음은 기본 공유 계정 `maki`를 사용하는 **새 `postgres` 인스턴스**에 초안을 설치하는 예입니다. 앞 단계와 같은 호스트·셸에서 root로 실행하세요. 목적지에 파일이나 심볼릭 링크가 있으면 중단합니다.

```bash
(
  set -eu
  dest=/etc/maki/volumes/postgres.toml
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    echo "기존 설정을 보존합니다: $dest" >&2
    exit 1
  fi
  install -m 0640 -o root -g maki "$draft_dir/postgres.toml" "$dest"
  stat -c '%U:%G %a %n' "$dest" /etc/maki/secrets/postgres.token
)
```

정상적인 예는 설정에 `root:maki 640`, 키에 `root:root 400`이 표시됩니다. 볼륨 TOML은 크기 1MiB 이하, 하드 링크 수 1인 일반 파일이어야 하고 그룹이나 다른 사용자에게 쓰기 권한이 있으면 거부됩니다. `/var/lib/maki/postgres`가 아직 없는 새 볼륨이라면 `install -d -m 0700 -o maki -g maki /var/lib/maki/postgres`로 준비합니다. 이미 backing 데이터가 있는 경로에서는 새 볼륨 생성 절차를 멈추세요. [파일 권한 검사](../configuration.md#configuration-file)

### 새 볼륨에서 메타데이터 암호화하기

[빠른 시작](quickstart.md)의 `maki volume setup`은 슈퍼블록, 할당·해제 표, 저널과 슬롯 헤더, 체크포인트를 기본으로 암호화합니다. 데몬은 `backing.metadata_key`로 지정한 systemd 자격 증명을 사용합니다. 오프라인에서는 같은 키가 담긴 `backing.offline_metadata_key` 파일을 root로 읽어 `maki volume inspect`와 `maki check <설정 파일> --deep`을 실행합니다. 키는 이 파일과 별도로 안전하게 백업하세요.

아래 수동 생성 예제는 기존 형식을 사용합니다. 수동으로 새 볼륨을 만들 때도 암호화하려면 생성 전에 [두 키 참조](../configuration.md#sealed-metadata)를 설정하고 키 파일을 읽을 수 있는 계정으로 생성하세요. 기존 볼륨의 설정에 키 참조를 추가하면 열 수 없습니다. 형식을 바꾸려면 새 볼륨에 데이터를 복원해야 합니다. 별도의 롤백 보호 형식과 함께 사용할 수 없습니다.

물리 파일의 크기나 빈 영역, 입출력 시각과 위치는 계속 관찰할 수 있습니다. [저장소에서 관찰 가능한 정보](../storage-threat-model.md)를 참고하세요. 파일 구조와 사용량까지 숨기려면 새 볼륨을 [고정 크기 컨테이너](access-pattern-protection.md)에 만드세요. 디스크 공간을 처음부터 모두 차지합니다. 여러 시점의 사본이나 실시간 입출력을 보는 관찰자까지 막으려면 레이아웃을 `write-oblivious`나 `oblivious`로 고르세요. 숨기는 것이 많을수록 느리고 비쌉니다.

## 3. 생성·검사·마운트를 구분하기

| 단계 | 무엇을 확인하는가 |
|---|---|
| TOML을 작성한 직후 | 아직 볼륨이 없습니다. `maki check`는 기존 backing을 열기 때문에 빈 디렉터리에서 설정 초안만 검사하는 용도로 사용할 수 없습니다. 시험 생성은 별도의 빈 backing과 새 이름으로 진행하세요. |
| 새 볼륨 생성 | backing 디렉터리를 준비한 다음 `runuser -u maki -- maki volume create /etc/maki/volumes/postgres.toml`을 실행합니다. 이 명령은 디스크에 형식 메타데이터를 기록합니다. |
| 생성한 볼륨 검사 | `maki volume inspect /etc/maki/volumes/postgres.toml`에서 볼륨 UUID와 저장된 크기를 기록하세요. `maki check /etc/maki/volumes/postgres.toml`은 설정과 저장된 형식의 일치 여부를 검사합니다. 공급자 접속과 실제 키 검증은 데몬을 기동할 때 이뤄집니다. |
| LVM·XFS 최초 준비 | root로 `maki-attach provision --volume postgres`를 실행합니다. 이 명령이 새 장치에 PV·VG·LV·XFS를 만들고 실제 UUID를 읽어 attach TOML을 생성합니다. 저장소의 `examples/postgres-local/attach.toml`에는 자리표시자가 들어 있으므로 생성된 파일과 비교할 때 사용하세요. 옵션과 실행 순서는 [배포 가이드](../deployment/postgres.md#4-storage-layout-and-attach-configuration)에 있습니다. |
| 실행 전 계획 확인 | root로 `maki-attach attach --volume postgres --plan`을 실행해 VG/LV와 마운트 경로를 검토합니다. 실제 연결과 마운트는 시작하지 않습니다. |
| 첫 기동 후 확인 | 구성이 준비되면 `systemctl start maki-workload@postgres.target`을 실행합니다. `maki-attach verify --volume postgres`로 현재 마운트의 신원을 검사하고, `maki status /etc/maki/volumes/postgres.toml`로 데몬 상태를 확인합니다. 준비 단계에서 만들어진 `/srv/postgres/.maki-sentinel`의 내용이 볼륨 UUID와 일치하는지 확인합니다. |

`volume_uuid`는 Maki 볼륨, `fs_uuid`는 그 위의 XFS, `[lvm_identity]`의 UUID는 PV·VG·LV를 식별합니다. 각 값은 자신이 만든 장치에서 얻어야 합니다. PostgreSQL처럼 자동 기동할 서비스는 해당 인스턴스에 등록하고 매번 시작 직전에 `maki-attach verify`가 성공해야 올라가도록 설정합니다. [attach 예시](../../examples/postgres-local/attach.toml) · [PostgreSQL 유닛 등록](../deployment/postgres.md#5-register-the-postgresql-unit)

## 4. 운영 중 설정 변경하기

- **즉시 바꿀 수 있는 값**은 이미 켜진 읽기 캐시의 크기와 TTL입니다. 예를 들어 `maki reload /etc/maki/volumes/postgres.toml cache --ttl 1m`은 TTL만 바꿉니다. 크기는 한 암호화 단위 이상, 장치 크기 이하로 지정하세요. 다음 기동에도 유지하려면 볼륨 TOML에도 같은 값을 기록합니다. [캐시 재설정](../configuration.md#read-cache)
- **다음 기동에 반영할 값**에는 캐시 모드, `verify_on_hit`, 큐·재시도·타임아웃 설정이 있습니다. 유지보수 창에 워크로드 타깃을 중지하고 마운트 해제와 데몬 종료가 완료된 뒤 설정을 반영해 다시 시작하세요. 유닛이나 drop-in을 편집했을 때는 `systemctl daemon-reload`도 실행합니다. [정상 중지와 재시작](quickstart.md)
- **생성 시 정하는 값**에는 최대 장치 크기, 블록·암호화 단위, 샤드 크기, 공급자 유형과 호환 ID, 로컬 키의 식별자가 있습니다. 값을 바꾼 TOML로 기존 backing을 열면 불일치가 발생합니다. 같은 이름의 키 파일에 새 키를 넣어도 기존 데이터를 읽을 수 없습니다. [호환성 기준](../configuration.md#compatibility-identity) · [키 교체 절차](../key-rotation.md)

**선택 기능**은 해당 파일과 계정 구성이 달라질 때 추가하세요. 원격 암호화는 공급자가 평문을 받으므로 엔드포인트·TLS·인증·공급자 계약을 함께 검토합니다. 볼륨별 전용 계정과 TPM2 봉인 키는 서비스 drop-in과 자격증명 이름까지 함께 바뀝니다. 롤백 보호는 새 볼륨을 만들 때 별도 witness와 용량을 정하는 방식입니다. [원격 공급자 설정](../configuration.md#providers) · [전용 계정과 TPM2](../deployment/isolated-credentials.md) · [롤백 보호](../rollback-protection.md)

## 설정이 거절될 때

| 보이는 현상 | 먼저 확인할 항목 |
|---|---|
| 줄·열과 함께 TOML 오류가 나온다 | 키가 올바른 섹션 안에 있는지, 블록 크기가 정수인지, 용량·시간 단위의 철자와 따옴표가 맞는지 확인하세요. |
| 설정을 읽을 수 없거나 쓰기 권한 오류가 난다 | `stat -c '%U:%G %a %h %n' /etc/maki/volumes/postgres.toml`로 소유자·모드·하드 링크 수를 확인하고, 서비스 사용자가 상위 디렉터리를 통과할 수 있는지 확인하세요. |
| `maki-admin` 그룹 사용자가 상태 조회 시 TOML 읽기 오류를 받는다 | 기본 패키지에서 이 그룹은 제어 소켓에 접근할 수 있습니다. `maki status --socket /run/maki-control/postgres/control.sock`으로 확인하세요. |
| 자격증명을 찾을 수 없거나 키 검증이 실패한다 | TOML의 참조 이름과 `systemctl cat maki@postgres.service`의 `LoadCredential=` 이름, 실제 인스턴스의 키 파일 경로를 대조하세요. 키를 출력하지 않고 별도 보관본의 신원을 확인하세요. |
| attach에서 UUID·sentinel 불일치가 난다 | 현재 마운트와 생성 기록을 대조하고 애플리케이션 시작을 보류하세요. 파일시스템 재생성이나 sentinel 덮어쓰기는 원인 확인을 대신할 수 없습니다. [복구 절차](recovery.md) |
| 쓰기가 공간 부족으로 거절된다 | backing 파일시스템의 남은 공간, 저널 크기, 두 예비 공간을 확인하세요. 가상 장치 안에서 보는 XFS 여유 공간과 backing 호스트의 여유 공간은 각각 확인해야 합니다. [저널과 공간 기준](../configuration.md#journal-bounds) |
