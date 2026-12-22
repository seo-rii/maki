# Maki 한국어 운영 안내

Maki는 리눅스에서 암호화된 블록 장치를 제공합니다. 예제 볼륨 `demo`에서
응용 프로그램이 읽고 쓰는 곳은 `/srv/demo`이고, Maki가 암호문과 메타데이터를
보관하는 곳은 `/var/lib/maki/demo`입니다. 처음이라면 폐기 가능한 시험 VM에서
[빠른 시작](quickstart.md)을 따라 파일 하나를 쓰고, 서비스를 멈췄다가
다시 시작해 같은 파일을 읽어 보세요.

[Debian 12](../getting-started/installation-debian.md)에서는 DEB를,
[RHEL 9 계열](../getting-started/installation-rhel.md)에서는 RPM을 설치합니다.
설치 후에는 두 환경에서 같은 절차로 볼륨을 만들고 연결합니다.
기준 플랫폼은 Debian 12입니다. EL9 자동 테스트는 CentOS Stream 9 컨테이너와
Rocky Linux 9 가상 머신에서 실행하며, RHEL 9 자체에서는 아직 검증하지 않았습니다.
[지원 범위](../deployment/support-matrix.md#host-platform) · [English operator guide](../getting-started/operator-guide.md)

| 지금 하려는 일 | 안내 |
|---|---|
| 처음 설치해서 파일을 쓰고, 재시작한 뒤 다시 읽기 | [빠른 시작](quickstart.md) |
| 볼륨·마운트 설정을 어디에 두고 무엇을 확인하는지 알기 | [설정 방법](configuration.md) |
| 디스크만 본 사람에게 볼륨의 구조와 사용량을 숨기기 | [고정 크기 컨테이너](access-pattern-protection.md) |
| 시작 실패, 키 오류, 공간 부족, 종료 중 멈춤의 원인 찾기 | [장애 진단과 복구](recovery.md) |
| 백업할 파일과 키를 고르고 새 호스트에서 복원을 검증하기 | [백업과 복원](backup-removal.md) |
| 볼륨을 보존한 채 패키지를 제거하거나 실습 볼륨을 폐기하기 | [제거와 데이터 보존](backup-removal.md#5-보존-패키지-제거와-영구-폐기) |

이미 사용 중인 볼륨에서 문제가 생겼다면 [장애 진단](recovery.md)부터 시작하세요.
빠른 시작의 키 생성, 초기화, 포맷은 새 볼륨을 만드는 단계입니다.
원격 암호화 공급자나 PostgreSQL을 구성할 때는 해당 배포 예제와
설정 항목도 함께 확인하세요. [PostgreSQL 배포 안내](../deployment/postgres.md) ·
[전체 문서 색인](../README.md)
