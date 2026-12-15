# 백업, 복원 연습과 패키지 제거

먼저 복원할 대상을 정하세요. 파일 하나를 되찾는 일, 데이터베이스를 특정 거래 시점으로 되돌리는 일, 장애가 난 호스트에서 같은 Maki 볼륨을 다시 여는 일에는 필요한 자료가 다릅니다. 아래 예시는 [빠른 시작](./quickstart.md)의 볼륨 `demo`를 사용합니다.

| 되찾을 대상 | 백업할 곳과 자료 | 복원할 곳 |
| --- | --- | --- |
| 일반 파일이나 디렉터리 | 검증된 마운트 지점(예시에서는 `/srv/demo`)에서 파일 내용과 필요한 소유권·권한을 보관합니다. 여러 파일이 함께 바뀌면 쓰기 작업을 멈춘 뒤 복사합니다. | 별도 디렉터리에 풀어 파일을 열고 비교한 뒤 필요한 파일만 되돌립니다. |
| 데이터베이스의 특정 시점 | DB가 제공하는 일관된 백업을 만들고, 목표 시점까지 필요한 복구 로그와 확정 거래 기록을 함께 확보합니다. | 격리된 시험 DB에 복구해 내용과 마지막 거래를 확인합니다. 새 Maki 볼륨으로 옮길 때도 이 방법을 쓸 수 있습니다. |
| 같은 UUID와 키를 쓰는 볼륨 전체 | 정지한 호스트의 `backing.root` 전체와 설정을 보관합니다. 롤백 보호 설정이 있으면 아래 witness 절차를 따릅니다. | 일반 v2 복구는 빈 시험 호스트나 분리된 새 호스트에서 연습합니다. 원격 witness 복원은 등록된 대상에서 별도 승인이 필요합니다. |

마운트 지점에서 읽은 파일과 DB 덤프에는 애플리케이션이 읽는 평문이 들어갈 수 있습니다. 그 사본은 백업 저장소의 암호화와 접근 권한으로 보호하세요. 반대로 `/var/lib/maki/demo`는 호스트가 암호화된 데이터와 복구 메타데이터를 저장하는 예시 위치입니다. 실제 경로는 해당 볼륨 TOML의 `[backing].root`에서 확인합니다.

## 1. 복구 시점과 키 기록하기

- 각 백업에 시각, 볼륨 이름과 UUID, 포맷, 설치한 패키지 리비전, 암호화 제공자(provider)와 호환성 ID, 키 버전 또는 비밀 저장소 참조를 기록합니다. 파일시스템 UUID와 LVM의 PV·VG·LV 식별자도 남겨야 복원한 마운트 대상을 구별할 수 있습니다.
- 파일 목록·해시 또는 DB에서 확정된 마지막 거래와 내용을 **백업과 독립된 기록**에 남깁니다. 기본 v2와 discard를 지원하는 v3는 과거의 일관된 볼륨 전체를 복원해도 정상으로 열릴 수 있습니다. 백업 해시는 복사 오류를, 독립된 거래 기록은 원하는 시점까지의 복구 여부를 확인하는 데 씁니다. [포맷과 검증 범위](../status.md)
- 원래 데이터에 접근할 키와 provider 자격 증명은 비밀 관리 절차로 따로 보관합니다. 키가 교체되었으면 보존할 백업의 각 세대에서 필요한 키 버전에 계속 접근할 수 있어야 합니다. 서비스 설정이나 자격 증명 **이름**만 기록해 두면 원래 키를 복구할 수 없습니다. [키·자격 증명 복구](../key-rotation.md)

### 일반 파일 한 개를 백업하고 되읽는 예

빠른 시작의 `/srv/demo/hello.txt`처럼 더 이상 바뀌지 않는 파일은 볼륨을 연결한 상태에서 복사할 수 있습니다. 아래 예시는 별도로 마운트한 백업 저장소 `/mnt/maki-backups`와 임시 복원 디렉터리를 사용합니다. 처음의 `verify`가 실패하면 파일을 복사하지 않습니다.

```bash
(
  set -euo pipefail
  umask 077
  findmnt --mountpoint /mnt/maki-backups >/dev/null
  maki-attach verify --volume demo
  copy=$(mktemp -d /mnt/maki-backups/demo-file.XXXXXXXX)
  cp --preserve=all -- /srv/demo/hello.txt "$copy/hello.txt"
  trial=$(mktemp -d)
  cp --preserve=all -- "$copy/hello.txt" "$trial/hello.txt"
  cmp -- /srv/demo/hello.txt "$trial/hello.txt"
  printf '백업 %s, 비교에 성공한 시험 복원본 %s\n' "$copy" "$trial"
)
```

비교가 통과하면 시험 복원본을 열어 내용과 필요한 소유권·권한을 확인합니다. 나중에 원본이 사라졌을 때 검증할 수 있도록 백업 당시의 파일 해시도 독립된 기록에 남겨 두세요. 사용 중인 DB에는 해당 DB의 백업 방법을 적용합니다.

## 2. 정지한 일반 v2 볼륨 전체 백업하기

다음은 systemd 패키지 구성에서 같은 볼륨을 새 호스트에 복구하기 위한 절차입니다. 디스크에 쓰는 도중에 backing 파일들을 차례로 복사하면 저널, 체크포인트, 데이터 파일의 시점이 달라질 수 있습니다.

1. 애플리케이션과 자동 재시작 주체를 정지하고 DB 연결을 닫습니다. 검증된 마운트 지점을 데몬이 I/O를 받는 동안 마운트 해제합니다. VG에 추가 LV가 있으면 이 단계에서 `maki-attach detach --volume demo`로 VG와 NBD 연결까지 해제하고 데몬은 유지합니다.
2. `maki drain /etc/maki/volumes/demo.toml`의 성공과 응답의 `data.checkpoint_sequence`를 기록합니다. `maki status /etc/maki/volumes/demo.toml`에 `data.io_state`가 `drained`로 표시되어야 합니다. 마운트 해제나 drain이 실패하면 복사를 시작하기 전에 원인을 해결합니다.
3. 정비 중 자동 복구를 막고 `systemctl stop maki-workload@demo.target`을 실행합니다. 워크로드와 attach·daemon 유닛이 모두 `inactive`가 될 때까지 기다린 뒤 `maki check /etc/maki/volumes/demo.toml --deep`의 결과를 확인합니다. [마운트 해제, drain 및 서비스 정지 순서](../key-rotation.md#rotate-a-credential-while-retaining-the-encryption-key)
4. backing 디렉터리 전체, 볼륨 TOML, attach TOML을 새 백업 세대에 보관합니다. DB 파일이나 shard만 골라 담으면 볼륨을 복구할 수 없습니다. 같은 호스트에서 디렉터리 복사를 쓴다면 `cp --reflink=never`처럼 데이터를 실제로 복사하는 방식을 사용하세요. Maki는 하드 링크가 있는 backing 파일을 거부합니다. reflink로 복사한 파일은 원본과 저장 블록을 공유해 운영 중 필요한 공간 보장이 깨질 수 있습니다. [backing 파일시스템 요구 사항](../deployment/support-matrix.md#backing-store-below-maki)

다음은 빠른 시작과 경로가 같은 호스트에서 root가 GNU tar로 새 백업을 만드는 예입니다. `/mnt/maki-backups`가 원본과 별도 저장소에 마운트되어 있고 여유 공간과 접근 권한이 충분한지 먼저 확인하세요. 운영에서 추가로 설치한 systemd 설정과 DB 복구 기록도 별도로 보관합니다.

```bash
(
  set -euo pipefail
  umask 077
  findmnt --mountpoint /mnt/maki-backups >/dev/null
  backup=$(mktemp -d /mnt/maki-backups/demo.XXXXXXXX)
  tar --sparse --acls --xattrs --numeric-owner -cf "$backup/volume.tar" -C / \
      var/lib/maki/demo etc/maki/volumes/demo.toml etc/maki/attach/demo.toml
  cd "$backup"
  sha256sum volume.tar > SHA256SUMS
  sha256sum --check SHA256SUMS
  printf '백업 위치: %s\n' "$backup"
)
```

보관처로 전송한 뒤 그곳에서 독립 보관한 해시와 다시 비교합니다. 백업 시각, 해시, 정지와 검사 결과, 저장 위치를 같은 세대의 기록으로 연결해 두세요. 이 호스트의 서비스를 재개할 때는 정비를 위해 건 자동 복구 제한을 원래대로 되돌리고, 워크로드 target을 시작한 뒤 마운트와 앱 데이터를 확인합니다. [서비스 시작과 확인](./quickstart.md)

## 3. 일반 v2 복원 연습하기

1. 운영 호스트에 영향을 주지 않는 별도 호스트를 준비합니다. 운영 볼륨의 마운트 지점이나 기존 backing 위에 풀지 마세요. 시험 호스트에서 같은 검증 리비전을 설치하고 서비스 계정과 디렉터리를 준비한 뒤, 백업의 해시를 독립 기록과 대조합니다. 해당 세대의 디렉터리에서 `tar -tf volume.tar`로 경로를 확인하고, 신뢰한 아카이브를 비어 있는 시험 디렉터리에 풉니다. 예시 아카이브에는 `var/lib/maki/demo`와 두 설정 파일이 각각 원래의 상대경로로 들어 있습니다.
2. 원본과 같은 볼륨 UUID·암호 호환성·키를 유지해 전체 backing과 설정을 복원합니다. backing은 시험 호스트의 `maki:maki` 소유이고 루트 디렉터리 모드는 `0700`이어야 합니다. 볼륨 TOML은 `root:maki 0640`, attach TOML은 `root:root 0600`, 패키지 구성의 자격 증명 원본 파일은 `root:root 0400`으로 복구합니다. 원본 호스트의 숫자 UID가 이 호스트와 같다고 가정하지 마세요. 설정의 마운트 지점을 준비하고 기존 backing에 `maki volume create`를 실행하지 않습니다.
3. 서비스를 시작하기 전에 아래 두 명령이 성공하는지 확인합니다. 검사에서 `unproven`이 나오면 읽은 내용의 내구성이 확인되지 않았다는 뜻입니다. 특히 Linux 읽기 전용 마운트에서는 deep 검사도 디스크에 반영된 상태까지 증명할 수 없습니다. [읽기 전용 검사](../operations.md#checking-a-backing-that-cannot-be-written)

   ```bash
   maki volume inspect /etc/maki/volumes/demo.toml &&
       maki check /etc/maki/volumes/demo.toml --deep
   ```

4. 시험 호스트에서만 워크로드 target을 시작한 뒤 `maki-attach verify --volume demo`로 장치와 마운트 식별자를 확인합니다. 복원한 파일을 직접 읽어 예상 내용·권한·해시를 확인하고, DB는 자체 무결성 검사와 독립된 거래 기록을 대조합니다. 한 번 더 계획 정지·재시작한 뒤 같은 비교를 통과한 세대를 복원 가능하다고 기록합니다.

[새 호스트 복원 시험](../qualification/fresh-host-restore-validation-2026-09-17.md)에는 원본과 복원 대상 모두 Debian 12를 사용했습니다. 정상 정지한 v2, 로컬 provider, 단일 PV/LV, SQLite 조합을 검증했습니다. RHEL 9 계열이나 v3, 다른 DB·스토리지 조합은 해당 환경에서 복원 연습을 마친 범위를 기록하세요. 이전 v1의 쓰기 복구에는 별도 마이그레이션 절차가 있습니다. [새 호스트 복원 범위](../operations.md#fresh-host-restore-of-an-unchanged-v2-backing) · [포맷 호환성](../durable-recovery.md#before-replacing-an-existing-installation)

## 4. 롤백 보호 볼륨의 백업과 복원

witness는 backing 밖에서 어느 세대를 현재 상태로 인정하는지 기록합니다. 로컬 방식과 원격 방식 모두 실험 기능이며, 일반 v2/v3에는 이 검증이 없습니다. 보호된 볼륨을 분리한 뒤 `maki check <볼륨-TOML> --require-witness`를 실행하면 현재 witness가 선택한 매니페스트와 참조 페이지를 읽기 전용으로 검증합니다. 데이터 암호화 키와 실제 애플리케이션 읽기는 이후 attach와 복원 연습에서 따로 확인합니다. [witness 검증](../rollback-protection.md#verify-the-current-backing-against-its-witness)

### 로컬 witness

정지한 backing 전체와 해시를 보관하고, 독립된 영구 파일시스템의 witness는 제자리에 유지합니다. 원래 식별자로 복구하려면 **복사본이 현재 witness가 가리키는 세대와 정확히 일치**해야 합니다. 이후 쓰기가 커밋되면 어제 만든 백업은 이미 이 조건을 벗어날 수 있습니다.

원본과 시험 복사본을 같은 witness에 연결해 동시에 쓰지 마세요. 복구 시 실패한 backing을 보존하고, 전체 복원본과 올바른 설정을 준비한 뒤 오프라인 deep 검사와 애플리케이션 읽기를 수행합니다. 복원본이 희소 파일이어도 고정 크기 공간 예약에 필요한 실제 여유 공간을 확보하세요. witness가 없거나 일치하지 않으면 서비스는 정지 상태로 두고, 과거 시점이 필요하면 별도의 앱 백업을 새 볼륨·새 witness 식별자에 복구합니다. witness를 backing과 함께 과거로 되감으면 독립적인 최신성 검증을 잃습니다. [로컬 보호 볼륨 복구](../rollback-protection.md#backup-and-recovery-procedure)

### 원격 witness

Linux에서 워크로드를 정지하고 볼륨을 분리합니다. 데몬이 writer 권한을 반납한 상태로 원격 witness 서비스(authority)는 계속 가동합니다. 다음은 공식 원격 구성 예시입니다. writer 키를 읽을 수 있는 데몬 계정으로 실행하며, `/backup/maki`는 그 계정이 쓸 수 있는 **운영 backing 외부의 독립된 위치**여야 합니다.

```bash
runuser -u maki -- maki volume witness /etc/maki/volume-writer.toml &&
    runuser -u maki -- maki volume snapshot /etc/maki/volume-writer.toml /backup/maki/snapshot-001
```

- 세대마다 새 디렉터리 이름을 쓰고 비어 있는 목적지를 사용합니다. 명령이 성공하고 해당 경로의 `snapshot.json`과 승인 값을 확인할 때까지 목적지와 상위 경로를 고정하세요. 진행 중인 디렉터리를 백업 로테이션 작업이 이름 변경·교체하거나 backing 아래에 만들지 않도록 구성합니다.
- 성공 시 명령은 각 페이지를 인증해 복사하고 authority의 현재 세대를 다시 확인합니다. 출력된 `info: snapshot root <hex>`의 64자리 값을 해당 세대의 승인 기록으로 독립 보관하세요. 복제할 때는 `snapshot.json`과 비어 있는 `remote.operation.lock`을 포함한 스냅샷 전체를 보존합니다. 이 디렉터리를 데몬의 `backing.root`로 지정하지 마세요.
- 원격 보호에는 **승인한 과거 상태를 원래 식별자에 복원**하는 예외가 있습니다. 실제 `maki volume restore`는 등록된 운영 대상을 변경합니다. 관리자는 먼저 현재 상태를 되찾을 필요가 있는지 판단하고, 필요하면 새 디렉터리에 현재 세대 스냅샷과 승인 값을 따로 남깁니다. 현재 세대를 인증할 수 없으면 정지한 backing을 증거로 보존합니다.
- 정지 상태에서 `maki volume witness`로 현재 fence(쓰기 권한 세대 번호)와 현재 root를 확인합니다. 관리자 전용 설정, 읽을 스냅샷 디렉터리, 확인한 현재 fence와 현재 root, 독립적으로 승인한 스냅샷 root 순서로 복원을 요청합니다. 관리자 설정의 `backing.root`는 해당 저장소 식별자로 등록된 backing이어야 합니다. 복원은 fence·generation·epoch를 올리며 자동 정리가 교체 전 상태를 회수할 수 있습니다. 권한 반납 확인이 실패하면 먼저 witness를 다시 조회해 이미 전환되었는지 확인합니다.
- 연습은 독립된 시험 authority에 등록한 시험 볼륨과 그 볼륨에서 만든 스냅샷으로 진행합니다. 복원 후 witness가 선택한 상태를 확인하고 워크로드를 시작한 뒤 앞 절처럼 파일과 DB를 비교합니다. [원격 스냅샷·복원과 승인 인자](../remote-witness-service.md#snapshot-takeover-and-restore)

## 5. 보존, 패키지 제거와 영구 폐기

**보존할 때**는 각 세대에 복원 시험 결과, 필요한 키 참조, 독립된 시점·승인 기록, 만료 조건을 연결합니다. 오래된 백업을 없애기 전에 남길 세대로 필요한 파일이나 DB를 실제로 복원할 수 있는지 확인하세요. 다른 세대나 서비스가 같은 키 또는 witness를 쓰는지도 확인합니다. 독립 저장소와 그 백업의 보존 기간도 별도로 관리합니다.

**호스트에서 패키지만 제거할 때**는 모든 볼륨의 사용자를 확인하고 워크로드를 정상 종료합니다. 각 볼륨에서 `systemctl stop maki-workload@<볼륨>.target`을 수행하면 유닛 순서에 따라 마운트 해제와 detach가 끝나고 데몬이 마지막 drain을 합니다. 이 경로에서는 마운트 해제 전에 drain을 요청하지 마세요. 해당 워크로드, `maki@`, `maki-attach@`, `maki-recover@` 서비스와 `maki-workload@` target이 모두 `inactive`인지 확인합니다. `failed`와 `deactivating`은 정지 완료가 아닙니다. [계획 정지 확인 예시](../deployment/postgres.md#6-planned-stop-and-start)

| 배포판 | 모든 볼륨이 분리된 뒤의 패키지 제거 |
| --- | --- |
| Debian 12 | `apt remove maki`를 사용합니다. 신뢰된 attach 기록, 활성 Maki 유닛 또는 실패한 systemd 상태 조회가 있으면 패키지 제거 스크립트가 중단합니다. [Debian 패키지 동작](../../packaging/debian/README.md#removal-and-upgrade-behaviour) |
| RHEL 9 계열 | `rpm -e maki`를 사용합니다. attach 기록이나 활성 유닛이 있거나 systemd 상태 조회가 실패하면 제거가 거부됩니다. 현재 패키지는 dnf 보호 대상으로 등록되어 `dnf remove maki`는 볼륨을 분리한 뒤에도 거부됩니다. [RHEL 제거 절차](../getting-started/installation-rhel.md#upgrading-and-removal) |

제거가 거부되면 해당 유닛의 정지 실패나 남은 연결을 조사합니다. `/run/maki-attach/`의 기록을 수동으로 지워 통과시키면 정상 분리에 필요한 상태를 잃습니다. 패키지 제거 후에도 운영자가 만든 backing, 볼륨·attach 설정, 키 원본, 백업과 독립 witness 기록은 보존 대상입니다.

**영구 폐기**는 패키지 제거와 별도로 결정하세요. 대상 볼륨의 UUID와 경로, 보존해야 할 최종 세대, 보존 기한·복원 의무, 공유 키 사용처를 소유자와 확인한 다음 해당 저장소와 비밀 관리 체계의 승인된 폐기 절차를 적용합니다. 유일한 복호화 키를 폐기하면 암호화된 backing 사본만으로 데이터를 되찾을 수 없습니다.

### 빠른 시작의 일회용 demo 지우기

1. 시험 VM에서 앞서 기록한 볼륨 UUID와 경로를 대조합니다. 보존할 파일이 있다면 백업에서 한 번 되읽고, 실습에 쓴 모든 셸을 `/srv/demo` 밖으로 옮깁니다.
2. 먼저 [한국어 빠른 시작의 정지 블록](quickstart.md#5-완전히-정지하고-다시-읽기)을 실행합니다. 이때 마지막 **재시작** 블록은 건너뜁니다. 두 서비스가 `inactive`이고 마운트가 내려간 상태에서 진행합니다.
3. 아래 블록은 빠른 시작의 `demo` 전용입니다. 패키지가 설치된 상태에서 root Bash로 실행합니다. 자동 시작을 해제하고 서비스 정지를 다시 확인한 뒤에만 빈 마운트 지점, backing, 두 설정, 마지막으로 키를 지웁니다.

```bash
(
  set -euo pipefail
  systemctl disable --now maki-workload@demo.target
  for unit in maki-workload@demo.target maki-attach@demo.service maki@demo.service maki-recover@demo.service; do
    state=$(systemctl show -P ActiveState "$unit")
    if [[ "$state" != inactive ]]; then
      printf '%s: %s\n' "$unit" "$state" >&2
      exit 1
    fi
  done
  rmdir -- /srv/demo
  rm -r -- /var/lib/maki/demo
  rm -- /etc/maki/attach/demo.toml /etc/maki/volumes/demo.toml
  shred -u -- /etc/maki/secrets/demo.token
)
```

`rmdir`에서 멈추면 마운트가 남았거나 디렉터리에 파일이 있는지 먼저 확인하세요. 이 단계까지는 backing과 키가 보존됩니다. 그 뒤의 단계에서 멈췄다면 출력된 경로와 남은 파일을 확인하세요. 별도 저장소의 백업이나 키 사본은 각각 보존 기한에 따라 처리합니다. [영문 실습 정리 절차](../getting-started/quickstart.md#7-clean-up)
