# 장애 진단과 복구

볼륨 `demo`를 예로 듭니다. 실제 환경에서는 볼륨 이름과 마운트 경로를
자신의 설정으로 바꾸세요. 아래 조회는 호스트에서 root로 실행합니다.
먼저 **데몬이 볼륨을 열었는지**, **도우미가 올바른 파일시스템을 마운트했는지**,
**응용 프로그램이 데이터를 읽을 수 있는지**를 순서대로 확인합니다.

## 먼저 확인할 세 가지

```sh
systemctl status --no-pager maki@demo.service maki-attach@demo.service maki-workload@demo.target
journalctl -b --no-pager -n 100 -u maki@demo.service -u maki-attach@demo.service -u maki-recover@demo.service
findmnt --mountpoint /srv/demo
```

1. `maki@demo.service`가 시작하지 못했다면 현재 부팅의 데몬 로그에서 **첫 오류**를 찾습니다. 이후의 소켓 접속 실패나 재시도 제한은 그 결과일 수 있습니다.
2. 데몬은 실행 중인데 `maki-attach@demo.service`가 실패했다면 같은 시각의 도우미 로그를 봅니다. `findmnt`의 출력은 그 경로에 무엇이 마운트됐는지를 알려 줍니다. 정상 시작 후에는 `maki-attach verify --volume demo`까지 성공해야 응용 프로그램을 시작할 수 있습니다. 마운트되지 않은 `/srv/demo`에 시험 파일을 쓰면 호스트의 원래 파일시스템에 기록됩니다.
3. 데몬이 실행 중이면 다음 명령으로 상태를 읽습니다. `busy`는 측정 시점에 메타데이터 잠금을 얻지 못했다는 뜻입니다. 잠시 뒤 다시 읽고 `last_observed_state`와 같은 시간대의 로그를 비교하세요. [상태 필드 해설](../observability.md)

```sh
maki status /etc/maki/volumes/demo.toml
```

## 증상별 다음 단계

| 증상 | 확인과 조치 |
|---|---|
| RHEL 9 계열에서 systemd가 nbdkit 실행을 거부한다 | `ls -Z /usr/sbin/nbdkit`에서 `bin_t` 레이블을 확인하고, `ausearch -m AVC,USER_AVC -ts recent`로 같은 시각의 거부 기록을 확인하세요. `ausearch`는 `audit` 패키지에 들어 있습니다. [SELinux 정책과 패키지 충돌](../getting-started/installation-rhel.md#selinux) |
| RHEL 9 계열에서 연결한 볼륨 그룹이 `vgs`에 보이지 않는다 | LVM이 `system.devices`를 사용하면 기본 조회에서 목록 밖의 장치가 빠집니다. 연결된 장치가 `/dev/nbd0`임을 확인했다면 `vgs --readonly --devices /dev/nbd0`으로 조회하세요. 호스트의 자동 활성화를 피하려면 NBD 장치를 목록에 추가하지 마세요. [LVM 장치 목록](../getting-started/installation-rhel.md#the-lvm-devices-file) |
| 첫 시작에서 attach 설정이 없다는 메시지가 나온다 | `/etc/maki/attach/demo.toml`은 새 볼륨을 처음 준비할 때 생성됩니다. 새 빈 볼륨인지 확인한 다음 `maki-attach provision --volume demo`를 실행하세요. [최초 구성 절차](../getting-started/first-volume.md) 도중에 실패했다면 명령의 마지막 메시지와 [중단 후 복구](../getting-started/first-volume.md#recovering-from-a-failed-provisioning)를 따르세요. |
| 키를 읽을 수 없거나 키 검증이 실패한다 | 원래 키 파일의 위치·소유자·권한과 서비스의 `LoadCredential=` 매핑을 [설정 안내](configuration.md)와 대조합니다. 오프라인 `maki check`가 성공해도 실제 키로 암호문을 여는 검증은 attach 때 수행됩니다. 기존 볼륨은 백업에 보관한 원래 자격증명을 복구하세요. |
| `configuration mismatch` 또는 UUID 불일치가 나온다 | 쓰기 작업을 멈춥니다. 전자는 볼륨 TOML의 필드와 볼륨 생성 당시 값을, 후자는 attach TOML의 파일시스템·LVM 식별자와 최초 구성 기록을 비교합니다. 기대값을 현장에서 발견된 다른 장치 값으로 덮어쓰면 어떤 볼륨을 열고 있는지 확인할 수 없습니다. [식별자 검사](../storage-recovery.md#checking-storage-before-each-workload-start) |
| XFS 쓰기 검증에 `No space left on device`가 나온다 | 이미 마운트되어 있다면 `df -h /srv/demo`와 마운트 위치를 확인합니다. backing을 담은 파일시스템의 여유 공간은 `df -h /var/lib/maki/demo`로 별도 확인합니다. XFS가 꽉 차서 attach가 반복 실패하면 [수동 복구 절차](../operations.md#a-full-filesystem-cannot-be-attached)를 따르세요. 해당 절차에서 마운트 해제·VG 비활성화·NBD 분리가 모두 성공할 때까지 같은 셸로 잠금을 유지합니다. |
| 정지 시 마운트가 사용 중이거나 NBD 분리가 끝나지 않는다 | 응용 프로그램을 멈추고 마운트 안에 열린 파일이나 현재 디렉터리를 둔 셸을 정리합니다. 데몬은 계속 실행해 XFS가 남은 쓰기를 마칠 수 있게 합니다. [계획 정지 실패 후 재시도](../operations.md#retry-a-failed-planned-stop)에 따라 기록된 장치의 정리를 재시도합니다. |
| 원격 공급자가 응답하지 않거나 `drain`이 시간 초과된다 | 상태와 저널에서 공급자 오류, `io_state`, `drain_error`를 확인합니다. 시간 초과는 내구성 확인 응답이 아닙니다. 저장 경로나 공급자를 복구한 뒤, 계획 정지 절차에 따라 마운트가 해제된 상태에서 살아 있는 데몬에 다시 확인합니다. [제어 명령과 drain](../operations.md#control-plane) |

## 오프라인 검사 결과 읽기

응용 프로그램을 중지하고 볼륨을 정상 분리합니다. target 정지 명령이 끝나도
도우미와 데몬이 정리 중일 수 있습니다. 두 서비스가 모두 `inactive`가 되고
마운트가 내려갔는지 [정지 확인 절차](../getting-started/quickstart.md#5-planned-stop-with-a-durability-acknowledgement)에서 확인한 뒤 실행하세요.

```sh
maki check /etc/maki/volumes/demo.toml --deep
```

| 출력 | 다음 단계 |
|---|---|
| `clean`과 `check passed` | 볼륨 형식 검사를 마쳤습니다. 다시 시작한 뒤 마운트 식별자와 응용 프로그램의 실제 파일 또는 DB를 확인하세요. |
| `recoverable` | 어떤 단위를 저널에서 복구할 수 있는지 확인합니다. 정상 attach로 복구한 다음, 다시 정상 분리하고 deep check가 `clean`인지 확인합니다. |
| `unproven` | 읽기 전용으로 확인한 범위입니다. 원본을 보존하고 복구용 사본에서 추가 검증하세요. |
| `legacy` | 현재 바이너리로 이 형식을 attach할 수 없습니다. [이전 형식의 마이그레이션](../durable-recovery.md#before-replacing-an-existing-installation) 절차를 따르세요. |
| `unrecoverable`, `check FAILED` 또는 검사 중단 | 첫 `ERROR`와 종료 상태를 보관합니다. 잠금 점유·설정 불일치·권한 오류인지, 복구할 수 없는 데이터 오류인지 구분하세요. 데이터 오류라면 원본을 보존하고 [독립 백업의 복원 절차](backup-removal.md)를 사용합니다. |

서비스 상태·저널 시각·볼륨 이름·사용한 패키지 빌드·첫 오류를 함께 기록하면
다음 재시도와 비교할 수 있습니다. 키 내용, 토큰, 인증서 개인 키는 진단 자료에서 제외하세요.
[한국어 문서 목록](README.md) · [영문 스토리지 복구 안내](../storage-recovery.md)
