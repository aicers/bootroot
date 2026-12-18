<!-- markdownlint-configure-file {
  "MD013": { "tables": false, "code_blocks": false }
} -->

# CI/E2E

이 문서는 bootroot의 CI/E2E 검증 구조, 시나리오별 실행 흐름,
로컬 사전검증 방법, 실패 점검 기준을 정리합니다.

## CI 워크플로 구성

PR 필수 CI(`.github/workflows/ci.yml`)는 다음을 실행합니다.

- `test-core`: 단위/통합 스모크 경로
- `test-macos`: `macos-15`에서 `bootroot-agent`와 `bootroot-remote`를
  `aarch64-apple-darwin`용으로 빌드하고 코드 서명을 확인한 뒤, clippy와
  라이브러리 및 두 바이너리의 테스트를 실행
- `test-docker-e2e-matrix`: 전체 흐름 + 회전/복구 Docker E2E 조합 검증
  (14개 시나리오가 matrix 전략으로 병렬 실행)
- `test-registrar-redteam-docs`: 문서 전용 pull request를 위한 집중 registrar
  자격 증명 경계 게이트

확장 E2E(`.github/workflows/e2e-extended.yml`)는 별도 실행됩니다.

- `workflow_dispatch` 수동 실행
- `23:30 KST` 스케줄(UTC cron) + 당일 `main` 커밋 활동(KST) 게이팅

확장 워크플로는 복원력/경합 같은 무거운 검증을 위해 PR 필수 경로와
분리되어 있습니다.

## E2E 용어와 구성 축

용어 정의:

- `control node`: `bootroot`를 실행하며 step-ca와 OpenBao가 설치되어
  인프라 초기화와 서비스 상태 기록을 담당하는 머신
- `remote node`: `bootroot-remote`를 실행해 서비스 머신의 로컬 파일/설정을 반영하는 머신

E2E 시나리오는 다음 두 축의 조합으로 구성됩니다.

1. 전달 모드 (`bootroot service add --delivery-mode` 선택지)
2. 호스트 이름 매핑 모드 (E2E 스크립트 실행 모드)

전달 모드(`--delivery-mode`):

- `local-file`: `--delivery-mode`의 선택지입니다. 서비스가 step-ca/OpenBao/
  responder가 동작하는 같은 머신에 추가될 때 사용합니다.
- `remote-bootstrap`: `--delivery-mode`의 선택지입니다. 서비스가 다른
  머신에 추가될 때 사용하며, control node의 `bootroot`와 서비스 머신의
  `bootroot-remote bootstrap`을 함께 사용합니다.

호스트 이름 매핑 모드(E2E 실행 모드):

- `no-hosts`: E2E 스크립트가 사용하는 모드 이름입니다. 호스트 머신
  `/etc/hosts`는 수정하지 않고 `localhost`/IP 기반으로 step-ca, responder에
  접속합니다.
- `hosts`: E2E 스크립트가 사용하는 모드 이름입니다. 호스트 머신
  `/etc/hosts`에 `stepca.internal`, `responder.internal` entry를 추가해 해당
  이름으로 접속합니다. E2E에서는 실행 중에만 추가하고 cleanup에서 제거하며,
  운영 환경에서는 DNS/hosts를 지속적으로 관리해야 합니다.

공통 동작: 위 두 매핑 모드 모두 서비스 SAN(FQDN) 도달을 위해 step-ca
컨테이너 내부 `/etc/hosts`에 서비스 FQDN -> responder IP 매핑을 설정합니다.

운영 참고: E2E의 hosts 추가/정리는 테스트 편의를 위한 동작입니다. 운영 환경에서는
이름 매핑(DNS/hosts)과 서비스/에이전트 상시 실행을 지속적으로 관리해야 합니다.

## Docker E2E 검증 범위

PR 필수 Docker 조합 검증은 다음을 검증합니다.

- 로컬 전달 E2E 시나리오 (`no-hosts`)
- 로컬 전달 E2E 시나리오 (`hosts`)
- 원격 전달 E2E 시나리오 (`no-hosts`)
- 원격 전달 E2E 시나리오 (`hosts`)
- rotation/recovery matrix (`secret_id,eab,responder_hmac,trust_sync`)
- reinit 복구
- step-ca 인증서 SAN 및 Prometheus 메트릭 리스너
- compose 델타 없는 OpenBao TLS 전환
- `secrets/` 소유자 변경 이후 OpenBao TLS 인증서 재발급
- 같은 호스트의 두 인스턴스가 서로 독립적으로 유지되는지(설치,
  컨테이너, 볼륨, 게시 포트, HTTP-01 리스폰더 DNS 별칭)
- 실제 OpenBao를 상대로 한 registrar의 mint/deregister 동사(영속 바인딩,
  KV v2 compare-and-set 클레임, 재발급, 호스트 불일치 거부, 바인딩 없는
  정리, 두 가지 동시성 속성)
- 실제 OpenBao를 상대로 한 registrar 자격 증명 경계(매니페스트로 정의한 읽기 전용
  유출 번들, 무단 권한 상승 시도, 감사 용량, root 소유 상속 소켓 보호)

주요 스크립트:

- `scripts/impl/run-local-lifecycle.sh`
- `scripts/impl/run-remote-lifecycle.sh`
- `scripts/impl/run-rotation-recovery.sh`
- `scripts/impl/run-reinit-recovery.sh`
- `scripts/impl/run-stepca-san.sh`
- `scripts/impl/run-openbao-tls-no-delta.sh`
- `scripts/impl/run-openbao-tls-reown.sh`
- `scripts/impl/run-two-instance-isolation.sh`
- `scripts/impl/run-registrar-verbs-e2e.sh`
- `scripts/impl/run-registrar-internal-e2e.sh`
- `scripts/impl/run-registrar-internal-init-e2e.sh`
- `scripts/impl/run-registrar-redteam.sh`
- `scripts/impl/run-registrar-ca-rotation-e2e.sh`
- `scripts/impl/run-secrets-owner.sh`
- `scripts/impl/run-openbao-user.sh`
- `scripts/impl/run-postgres-user.sh`

위 스크립트 가운데 셋은 프로젝트 이름을 전혀 전달받지 **않고** 스스로
만들어 씁니다. `run-two-instance-isolation.sh`는 basename이 같은
두 compose 디렉터리에 두 인스턴스를 설치하고 각 인스턴스의 Compose
프로젝트를 그 인스턴스 자신의 `.env`에서 해석해야 하므로, 호출자가
`COMPOSE_PROJECT_NAME`을 넘기면 두 인스턴스가 하나로 합쳐집니다. 두
라이프사이클 스크립트는 다음 절이 설명하는 이유로 실행마다 하나의
정체성을 만들어 씁니다. 셋 모두 실행마다 고유한 `--instance-name` 값을
스스로 만들고 비어 있는 호스트 포트도 직접 고르며, 모든 정리와 잔여물
확인이 그 이름들로만 한정되므로 기본 `bootroot` 설치본이 이미 있는
호스트에서도 안전하게 실행할 수 있습니다.

registrar 시나리오 두 개는 이 논의 바깥에 있습니다. 둘 다 비어 있는 루프백
포트에 OpenBao 컨테이너 하나만 띄우므로 compose 프로젝트도, secrets 배선도
필요하지 않습니다. `run-registrar-verbs-e2e.sh`는 `#[ignore]`가 붙은
`registrar::verbs::tests` 라이브러리 테스트의 게이트이고,
`run-registrar-internal-e2e.sh`는 `registrar::internal::tests::live`의
게이트입니다. 둘 다 컨테이너의 접속 정보를 자식 프로세스의 환경 변수로
넘겨 테스트를 실행합니다. `run-registrar-internal-e2e.sh`는 bootroot
바이너리가 전혀 필요하지 않습니다. `run-registrar-verbs-e2e.sh`는 테스트
하나가 방금 발급한 정체성으로 `bootroot-remote bootstrap`을 실행하므로
`bootroot-remote`를 빌드하고, 그 바이너리 경로도 같은 방식으로 넘깁니다.

`run-registrar-redteam.sh`는 대신 실행마다 범위를 정한 전체 배포를
프로비저닝하고 실제 OpenBao 및 root 소유 소켓을 사용합니다. 공격자 모델은
매니페스트가 정의한 registrar 클라이언트 번들뿐이며 daemon 자격 증명이나
주변 호스트는 포함하지 않는 자격 증명 경계 게이트입니다. 코드 변경 pull
request는 Docker matrix에서, 문서 전용 pull request는 집중 companion job에서
실행하므로 모든 pull request가 정확히 하나의 이 게이트를 가집니다. 일반
wire/리스너 왕복은 cargo 테스트에, 인증서 갱신과 갱신 중 AppRole 미사용 확인은
예약된 endurance 스위트에 남습니다.

`run-registrar-ca-rotation-e2e.sh`는 같은 종류의 배포를 띄우고 엔드포인트 pin
파일에 배포 루트를 지정한 뒤, 실행 중인 엔드포인트 데몬을 상대로 전체
`rotate ca-key`를 실행합니다. 먼저 `--skip finalize`로 실행해 Phase 6 전에
멈추게 하고, 그 사이 확장된 pin 파일, 재발급된 두 표면 리프, 실제 연결이
제시하는 체인을 확인합니다. 그 다음 다시 실행해 재개하고 끝냅니다. 회전 전에
복사해 둔 클라이언트 쌍이 Phase 6 전까지는 수락되고 그 뒤에는 거부되는지,
재발급된 쌍으로 mint가 완료되는지, pin 파일에 신규 루트만 남는지도
확인합니다. 재개한 회전이 끝난 뒤에는 bootroot 내부 `auth/cert` 항목의
`certificate`가 게시된 내부 리프와 같은지, 그 리프를 신규 중간 CA가
발급했는지도 확인합니다.

내부 자격 증명 시나리오는 한 가지가 다릅니다. 컨테이너가 TLS를 제공합니다.
`auth/cert`는 *클라이언트 인증서*를 인증하므로 그것을 제시할 핸드셰이크가
있어야 하기 때문입니다. 컨테이너는 마운트된 디렉터리에 자신의 서버 인증서를
직접 생성하며(`-dev-tls`), 그 덕분에 서버 신뢰와 클라이언트 신뢰가 실제
배포에서와 똑같이 분리됩니다. 그 인증서의 CA는 서버를 검증하고, 각 테스트가
제시하는 클라이언트 리프는 그 테스트가 직접 만든 CA가 서명합니다. `auth/cert`
항목은 그 CA들 중 어느 것도 신뢰하지 않습니다. 실제 배포의 항목과 마찬가지로
리프 하나에 고정됩니다. CA가 아닌 인증서를 고정한 항목을 받아들일지는
`OpenBao`가 결정하므로, 목이 아니라 실제 서버를 상대로 여기서 증명합니다.
테스트는 다음을 확인합니다.

- 고정된 리프로 로그인되고, 그 토큰이 정확히 `bootroot-registrar-internal`만
  가집니다.
- 같은 중간 CA가 같은 SAN과 CN으로 발급한 두 번째 리프는 거부됩니다.
- 고정된 리프의 일련번호, SAN, 기관 키 식별자(AKI)를 그대로 복사했지만 키가
  다른 인증서는 거부됩니다.
- 항목을 새 리프로 다시 쓰면 새 리프로 로그인되고 이전 리프는 거부됩니다.
- 만료된 고정 리프는 `OpenBao`가 거부합니다.

항목의 나머지 부분에 대해 목으로는 증명할 수 없는 것도 계속 확인합니다. SAN
허용 목록이 배포의 다른 registrar 이름을 실제로 거부하는지,
`token_no_default_policy`가 발급된 토큰에서 `default`를 정말로 제외하는지,
그리고 정책 본문이 실제 ACL 엔진에게 보이는 그대로를 뜻하는지입니다.

`run-registrar-internal-init-e2e.sh`는 프로비저닝 쪽을 담당하며 컨테이너 하나가
아니라 배포 전체가 필요합니다. 엔드포인트가 활성화된 루프백 호스트에서
`bootroot init`을 실행하되, 그 전에
`bootroot infra install --registrar-endpoint-host/--registrar-endpoint-domain`으로
엔드포인트 술어를 `state.json`에 기록합니다. 따라서 이 실행은 `init`이
`infra install`이 기록한 값을 찾는다는 것도 보여 줍니다. 실행마다 고유한
인스턴스 이름으로 임시 디렉터리에 설치하고 비어 있는 포트 네 개를 새로
할당하므로 기본 설치본이 있는 호스트에서도 안전합니다. 포트를 옮기는 것은
타협이 아니라 핵심입니다. compose 기본값에서는 하드코딩된 step-ca / 리스폰더
주소와 실제로 유도한 주소를 구분할 수 없기 때문입니다. 이 시나리오는
리스너 전환, 기록된 `https://` URL, 여섯 개 파일로 이루어진 자격 증명 집합(보호
대상 다섯 개는 uid 0 / gid 0 / `0600`, 그 옆의 전용 CA 번들), 내부 SAN과
registrar 표면의 클라이언트·엔드포인트 이름이 해석되는 리스폰더 별칭, 그리고
`init`이 방금 발급한 자격 증명으로 수행하는 실제
`auth/cert/login`을 확인하며, 클라이언트 인증서 없이 같은 로그인을 시도하면
거부되는지도 함께 확인합니다.

그 로그인(`assert-login`) 뒤, `assert-internal-config-rotations` 앞에 세 단계가
이어집니다. 자격 증명이 리프에 고정된 형태를 끝에서 끝까지 지키는지 확인하는
단계입니다.

- **`assert-internal-pin`** — 항목의 `certificate`는 인증서 하나이며 그 DER이
  `registrar-internal/chain.pem`의 첫 번째 인증서와 같습니다. 리프의 발급자는
  배포의 중간 CA이고, `notAfter`는 9년보다 많이 남아 있으며, SAN은 정확히 내부
  이름입니다.
- **`assert-acme-forgery-refused`** — 내부 설정에서 파생한 설정으로
  `bootroot-agent --oneshot`을 실행해, 배포의 HMAC과 EAB로 step-ca의 ACME
  엔드포인트에서 내부 SAN의 인증서를 받습니다. 이 발급이 성공하는 것이 양성
  대조군입니다. 그 인증서로 시도한 `auth/cert/login`은 거부되고, 정당한 자격
  증명으로는 여전히 로그인됩니다.
- **`assert-old-shape-migration`** — 항목을 이전의 루트 CA 형태로 덮어쓰면
  위조된 인증서로 로그인됩니다. 그런 다음 `--force` 없이
  `bootroot rotate registrar-internal-credential`을 실행하면 항목과 리프가
  교체됩니다. 게시된 자격 증명으로 로그인되고, 위조된 인증서와 이전의 정당한
  리프는 거부되며, 데몬 대역이 신호를 받았고, 두 번째 실행은 최신 상태로
  보고하고 아무것도 변경하지 않습니다.

정당한 자격 증명의 로그인은 `assert-internal-config-rotations` 뒤에도 한 번 더
확인합니다.

소유권 분리의 반대쪽도 확인합니다. `OpenBao` Agent
사이드카의 설정, `AppRole` 쌍, 템플릿, 그리고 이들을 담은 디렉터리는 여전히
`secrets/`의 소유자에게 속해야 하며, root로 실행한 `init`이 이를 가져가서는
안 됩니다.
그 사이드카가 무엇을 향해 생성되었는지도 확인합니다. 이 시나리오는 `OpenBao`를
TLS로 전환하며, 두 에이전트는 전환 전에 파일이 작성되고 전환 후에 기동되므로
`agent.hcl`과 compose 오버라이드는 `https://` 주소와 리스너 리프 인증서를
검증할 CA 번들을 가리켜야 합니다. 평문 리스너를 향해 생성해도 기동 시점에는
드러나지 않습니다. 컨테이너는 뜨고 `init`도 성공하지만, 이후 에이전트는 TLS
포트에 평문으로 말하며 아무것도 갱신하지 못합니다.

여기서 `init`은 `sudo -n env`를 통해 root로 실행됩니다. 엔드포인트가 활성화된
`init`은 그 다섯 개 파일을 `root:root`로 게시하며, 그러지 못하면 어느 것도
게시하지 않기 때문입니다. **따라서 비밀번호 없는 sudo가 이 시나리오의
전제 조건이며**, 아무것도 설치하기 전에 전제 조건 블록에서 확인합니다. 그 이후
root 소유 `0700` 내부 디렉터리를 읽는 작업은 실행 전체를 승격하지 않고 필요한
호출마다 `sudo -n`을 사용합니다.

그런 다음 방금 프로비저닝한 배포 위에서 `bootroot infra up`을 실행하고 두 가지
소유권 검사를 한 번 더 수행합니다. `infra up`은 재귀적 소유권 정리로 끝납니다.
`secrets/` 아래 모든 항목을 그 디렉터리 자신의 소유자로 chown하는 일회성 root
컨테이너인데, 그래서 아무것도 다시 게시하지 않고도 root 소유권을 되돌릴 수 있는
일상적인 명령이기도 합니다. bootroot 내부 디렉터리는 이 정리 대상에서 제외되며,
그 사실이 지켜지는지 확인하는 곳이 바로 여기입니다. 보호 대상 다섯 개는 그
뒤에도 `0:0:600`이고, 사이드카 트리는 여전히 정리가 고쳐 주어야 할 대상입니다.
`reinit`과 CA·step-ca 비밀번호 교체도 같은 정리에 도달합니다.

매트릭스는 이 스크립트를 두 번 실행합니다. `registrar-internal-init`은 위의
루프백 호스트이고, `registrar-internal-init-routable`은 `BIND_MODE=routable`로
`BIND_HOST`(기본값은 Docker 브리지 게이트웨이 `172.17.0.1`)에
`--stepca-bind`와 `--http01-admin-bind`(그리고
`--http01-admin-tls-required`)를 주어 설치한 뒤 나머지는 같은 순서로
실행합니다. 각 bind는 해당 서비스의 루프백 게시에 더해지는 것이 아니라 그것을
*대체*하므로, 이런 호스트에서는 생성된 `agent.toml`이 bind 주소를 담아야
합니다. step-ca의 ACME 디렉터리는 그 주소에서, 리스폰더 admin API는 TLS로
도달하며, 엔드포인트 데몬이 자신의 인증서 두 개를 이 주소로 주문하고
갱신합니다. 내부 리프 자체는 오프라인으로 서명하므로 어느 쪽도 쓰지 않지만,
위의 위조 인증서 단계는 이 주소로 주문합니다. `OpenBao`는 두 실행 모두 루프백에
둡니다.

공용 감사 저장소를 확인하는 곳도 여기입니다. 엔드포인트 술어를 심는 유일한
시나리오이기 때문입니다. 술어를 심는 단계에서 이 실행이 `bootroot init
--agent-config`에 넘길 운영자 설정 파일도 함께 씁니다. `[registrar]
audit_store_dir`이 저장소를 지목하고 `[registrar_endpoint] enabled = true`로
두 활성화 출처를 일치시킵니다. 두 값이 다르면 `init`이 진행을 거부하기
때문입니다. 이 시나리오는 `bootroot-agent`를 기동하지 않으므로, 설치 측만 읽는
파일에서 `[registrar_endpoint]`가 활성이어도 아무것도 시작되지 않습니다. `init`
이후에는 저장소가 root 소유 `0700`이므로 `sudo -n`을 통해 다음을 확인합니다.
저장소가 `records/`, `openbao/`와 함께 존재하는지, 저장소와 `records/`는
`0:0:700`인데 `openbao/`는 컨테이너 사용자에게 넘어갔는지, 렌더링된 오버라이드가
`<audit_store_dir>/openbao`를 바인딩하고 OpenBao의 나머지 두 마운트를 다시
선언하는지, 그리고 실행 중인 컨테이너의 `/openbao/audit`이 호스트 저장소의 bind
mount인지입니다. 또한 실행 중인 컨테이너의 `openbao.hcl`이 저장소 기반 장치 —
`path = "file"`과 `file_path = "/openbao/audit/audit.log"` — 를 선언하는지,
그리고 `sys/audit`이 장치를 정확히 하나, `file/`만 나열하는지도 확인합니다.
마지막의 권한 없는 `infra up`은 이 확인들을 반복하고 — 내부로 들어갈 수 없는
저장소에 대해 선택 경로가 동작한다는 증거입니다 — 이어서 공용 확인의 파일 형태인
`assert_openbao_audit_log`를 `run-registrar-redteam.sh`와 마찬가지로 실행합니다.
이 헬퍼는 `docker exec`로 *컨테이너* 경로를 읽으므로, 올바른 bind mount는
헬퍼에게 투명합니다.

**reopen 프로브**가 모든 풀 리퀘스트마다 실행되는 곳도 이 시나리오입니다.
`OpenBao`가 `SIGHUP`에 파일 감사 장치를 reopen한다는 것은 `bootroot-agent`의
무손실 로테이션이 기대는 성질이며 이미지의 성질이므로, 가정하지 않고 실행 중인
이미지에 대해 확립합니다. 프로브와 그 두 반증 자체 시험(`SIGHUP`을 무시하는 같은
이미지의 대역, 그리고 프로브의 예산이 지난 뒤에야 reopen하는 대역), 그리고
프로브의 모든 대기가 기대는 명령 한정의 자체 시험은 예전에는 로컬
라이프사이클에서 실행되었습니다. 그 시나리오에는 이제 파일 장치가 없으므로, 이
시나리오의 `assert-audit-rotation` 바로 앞 `assert-audit-reopen-probe` 단계에서
저장소 기반 장치에 대해 실행합니다. 이곳의 리스너는 TLS로만 응답하므로 프로브는
자격 증명의 CA 번들을 읽을 수 있게 복사한 사본으로 리스너를 검증하며, 프로브의
AppRole 자격 증명은 `default` 정책만 가지므로 KV 읽기는 `403`으로 응답하고
프로브는 이를 받아들입니다. 프로브는 새 파일을 활성 파일로 만들므로, 공용 확인을
다시 실행하기 전에 새 AppRole·KV 트래픽을 발생시킵니다.

저장소의 **예약량(reserve)**을 검증하는 것도 이 시나리오뿐이며, 세 부분으로
나뉩니다. 첫 번째는 호스트에 아무것도 요구하지 않습니다. 자기 전용 저장소
경로에 대해 엔드포인트가 켜진 `filesystem` 모드 `bootroot init`은
`provisioned, not activated`를 보고하고 멈춰야 하며, 이때 마운트 지점만
만들고 두 하위 디렉터리도, 이미지도, `/etc/systemd/system` 아래의 어떤 파일도
만들지 않아야 합니다 — 세 산출물은 Compose 오버라이드 옆에 기록될 뿐 아무도
설치하지 않습니다. 두 번째는 실제로 활성화하며, 호스트가 이를 감당할 수 있을
때만 실행됩니다. 생성된 `.mount` 유닛을 enable할 살아 있는 systemd,
`mkfs.ext4`, `dd`, `losetup`, 그리고 loop 장치가 필요합니다. `fallocate`는
선택 사항이며, 사용할 수 없으면 렌더링된 할당 명령이 `dd`로 대체합니다. 여기서는
렌더링된 phase 2 명령을 결과 출력에서 그대로 읽어 출력된 문자열 그대로
셸에 붙여 실행합니다 — 운영자가 그렇게 할 수 있다는 증거가 바로 이것입니다 —
그리고 이어지는 재실행이 `enforced`를 보고해야 합니다. 유닛 이름이
`systemd-escape --path`와 바이트 단위로 같은지, 로드된 유닛의 `Where=`가 설정된
저장소인지, 마운트가 파생된 이미지를 backing file로 갖는 loop 장치인지,
마운트가 올라온 직후와 재실행 뒤에 각각 이미지가 완전히 할당되어 있는지 —
앞쪽은 `mkfs.ext4` 뒤에 구멍이 남은 새 이미지가, 뒤쪽은
`-E lazy_itable_init=0`이 빠진 구현이 실패하는 확인입니다. 커널의
백그라운드 아이노드 테이블 처리는 마운트 몇 초 뒤에야 그 블록을 돌려주기 때문입니다 —, 마운트된 파일시스템 위에서
저장소 디렉터리와 두
하위 디렉터리가 각자의 계약이 정한 소유자와 모드를 갖는지 — 특히 저장소
디렉터리는 `mkfs.ext4`가 파일시스템 루트를 `0755`로 만들고 렌더링된 4단계가
그것을 `0700`으로 되돌리는 곳이므로 —, 두 번째 실행이 이미지 명령을 하나도
렌더링하지 않고 이미지를 이미 갖고 있던 아이노드와 크기, 파일시스템 UUID 그대로 남겨두는지, 그리고 예약량의 네 배를 쓰는 시도가 예약량
쪽에서 실패하고 호스트 루트 파일시스템이 그것을 흡수하지 않는지를 확인합니다.
정리 단계는 유닛을 disable하고 언마운트한 뒤 유닛과 두 drop-in, 이미지를
제거하며, 섹션 끝뿐 아니라 cleanup 트랩에서도 실행되므로 중간에 실패해도
저장소 상위 디렉터리 삭제가 마운트 안으로 들어가는 일이 없습니다. systemd가
없는 호스트 — macOS 프리플라이트나 컨테이너 실행기 — 는 건너뛴다는 줄을 남기고
지나갑니다.

세 번째는 활성화된 예약량 위에 *배포*를 올리며, 두 번째와 같은 호스트 조건에서만
실행됩니다. 실행 순서상 맨 마지막인데, 이 배포의 감사 장치를 위의 모든 확인이
대상으로 삼는 `directory` 모드 저장소에서 옮겨 오고, 마지막에는 실행 중인
컨테이너 아래에서 예약량을 가득 채우기 때문입니다. 먼저 이전 저장소를 가리키는
렌더링된 오버라이드를 제거하고 — `bootroot init`은 `--agent-config`가 다른
저장소를 해석하는 실행을 거부합니다 — 두 번째와 똑같은 방식으로 자기 예약량을
활성화한 뒤, 1단계가 준비된 산출물을 교체할 수 있도록 root로
`bootroot infra up`을 실행해 그 위에 스택을 올립니다. 이 bring-up 자체가 하나의
확인입니다. 오버라이드에서 bind 원본을 읽어 그 저장소 디렉터리를 검사하는데,
마운트가 올라온 상태에서 그것은 *마운트된 파일시스템의 루트*이므로, 4단계에서
`audit_store_dir`에 `chmod 0700`을 다시 적용하지 않은 실행은 바로 다음에 오는 이
명령에서 거부됩니다. 이어서 컨테이너의 `/openbao/audit`이 마운트된 저장소의 bind
mount인지, 두 하위 디렉터리와 감사 로그 자체가 마운트된 파일시스템 위에 있는지,
그리고 공용 확인 `assert_openbao_audit_log`가 — 그대로, 바뀐 것 없이 — 그 장치에
대해 통과하는지를 확인합니다. 자동 부팅 경로가 기대는 순서 관계는 설치된 파일이
아니라 systemd가 실제로 로드한 유닛에서 다시 읽습니다. `docker.service`가 마운트 유닛을
`Wants=`하고 그 뒤에 순서를 두며 강한 관계는 갖지 않는다는 것으로, 두 매뉴얼이
남긴 잔여 위험 그대로이지 그보다 강한 보장이 아닙니다. 그다음 스택을 멈췄다가
마운트 위로 다시 올립니다. 마운트 유닛은 여전히 active이고, 재시작된 컨테이너는
여전히 예약량에 바인딩되어 있으며, 감사 로그는 *늘어납니다*. 내용이 아니라
증가량인 이유는 이 장치가 이어 쓰기 때문입니다 — 이전 컨테이너가 남긴 항목만으로
공용 확인은 통과하며, 새 컨테이너가 쓰고 있음을 보여 주는 것은 증가량뿐입니다.
그 뒤의 `bootroot init`은, 그 시점에는 Compose 엔트리포인트가 `openbao/`를
컨테이너 사용자로 chown한 뒤인데도 여전히 `enforced`를 보고해야 합니다. 소유자를
비교하는 구현이 실패하는 확인입니다. 마지막은 다시 상한선이며, 이번에는 배포를
상대로 합니다. 예약량의 네 배를 쓰는 시도가 예약량 쪽에서 실패하고 호스트 루트
파일시스템은 그것을 흡수하지 않습니다. 활성화는 cleanup 트랩까지 호스트에
남습니다. 컨테이너가 마운트된 저장소 안으로 바인딩되어 있어 실행 중에는 언마운트가
거부되기 때문입니다.

세 부분 모두 `bootroot init`을 아무도 응답하지 않는 URL로 실행하며, 앞의 두
부분은 끝난 뒤 Compose 오버라이드를 지웁니다. 어느 쪽도 우연이 아닙니다. 감사
저장소는 Docker
호출보다 먼저 프로비저닝되므로 `enforced`에 도달한 실행은 그대로 초기화 본
과정으로 이어져, 진짜 `init`보다 먼저 이 시나리오의 OpenBao를 초기화해
버립니다 — 응답 없는 URL은 결과가 출력된 뒤, 배포의 어떤 것도 건드리기 전에
OpenBao 헬스 체크에서 실행을 멈춥니다. 그리고 오버라이드는 결과를 검증하기
*전에* 렌더링되므로, `provisioned, not activated`에서 멈춘 실행조차 자기
임시 저장소를 가리키는 오버라이드를 남깁니다. `bootroot init`은 렌더링된
오버라이드를 다음 `--agent-config`가 해석한 저장소와 대조해 둘이 다르면
거부하므로, 남겨 두면 이후의 모든 실행이 자기 판정 대신 그 오류로 거부됩니다.
세 번째 부분은 같은 규칙의 반대쪽입니다. 자기 저장소를 프로비저닝하기 전에 배포가
초기화될 때 쓰인 오버라이드를 제거하고, 자기가 렌더링한 오버라이드는 그대로
남깁니다. 바로 다음 줄의 bring-up이 그 파일에서 bind 원본을 읽기 때문입니다.

저장소의 상위 디렉터리는 run root가 아니라 물리적이고 world-traversable한 임시
디렉터리입니다. `bootroot init`은 저장소 위의 모든 기존 경로 구성요소가 심볼릭
링크가 아닌 디렉터리이고 `o+x`를 가질 것을 요구하는데, 떠오르는 위치는 모두 그
규칙에 걸리기 때문입니다. `RUN_ROOT`는 `mktemp -d`라 `0700`이고, macOS에서
`$TMPDIR`은 사용자별 `0700` 디렉터리이며 논리적 `/tmp`는 심볼릭 링크이고,
체크아웃 아래는 흔히 `0750`인 홈 디렉터리를 물려받습니다. 그래서 하네스는
`/tmp`를 물리적으로 해석하고, `$TMPDIR`이 전혀 사용되지 않도록 명시적인
`mktemp -d` 템플릿으로 그 아래에 기준 디렉터리를 만든 뒤 `chmod 0755`하고,
`init` 실행 전에 그 경로의 모든 구성요소를 스스로 검사합니다. 임시 디렉터리
구성이 달라지면 `init`의 상위 디렉터리 오류가 아니라 하네스 자신의 메시지로
실패하게 하기 위해서입니다. 정리 단계는 이 시나리오가 이미 요구하는 같은
`sudo -n`으로 그 기준 디렉터리를 제거하고, 남아 있으면 leftover로 보고합니다.

엔드포인트를 *사용하지 않는* 경우는 별도 시나리오로 두지 않았습니다. 나머지 모든
시나리오가 엔드포인트 비활성 호스트이며 `init`이 기록한 평문 `http://` URL로 실행
전체를 진행하므로, 전환되지 말아야 할 리스너가 전환되면 그 시나리오들이 곧바로
실패합니다. 그 시나리오들은 저장소도 프로비저닝하지 않습니다. 기록된 술어가
없으니 오버라이드도 렌더링되지 않고, OpenBao는 `stdout` 장치로 컨테이너 로그에
감사합니다. 로컬·원격 라이프사이클은 이 장치를 공용 확인의 `docker logs` 형태인
`assert_openbao_audit_docker_logs`로 확인합니다. `docker logs <instance>-openbao`에
`auth/approle/login` 응답과 `secret/data/...` 읽기 응답이 있는지, 로그인의
클라이언트 토큰이 `hmac-sha256:` 값으로만 나타나는지, 그리고 컨테이너가 상한이
있는 `local` 로깅 드라이버를 쓰고 `/openbao/audit`에 아무것도 마운트되지
않았는지입니다. 컨테이너 로그는 재생성될 때마다 비어 있는 상태로 시작하므로, 각
라이프사이클은 OpenBao의 마지막 재생성 이후, 확인 바로 앞에서 새 AppRole 로그인과
KV 읽기를 발생시킵니다.

### 라이프사이클 실행 두 개는 한 호스트를 공유할 수 있습니다

`run-local-lifecycle.sh`와 `run-remote-lifecycle.sh`는 실행마다 아이덴티티
전체를 스스로 만들어 냅니다. 그래서 두 번째 실행(다른 워크트리, 다른 에이전트
세션, 손으로 무언가를 확인하는 개발자)이 첫 번째 실행이 끝나기를 기다릴 필요가
없습니다. 각 실행은 다음을 수행합니다.

- 아티팩트 디렉터리의 basename과 자신의 pid로 인스턴스 이름을 만듭니다.
  앞에는 `e2e-local-` 또는 `e2e-remote-`가 붙고, `infra install`이 받아들이는
  39자에 맞춰 잘립니다. pid는 꼬리에 있고 자르기가 남기는 쪽이 꼬리이므로,
  아티팩트 basename이 같은 두 실행도 서로 다른 이름을 얻습니다.
- 그 이름을 `infra install --instance-name`에 넘기고 `BOOTROOT_INSTANCE`로
  내보내므로, Compose와 바이너리가 모든 컨테이너를 같은 이름으로 부릅니다.
- Compose 프로젝트는 같은 식별자에서 별도로, 자기 규칙에 따라 만듭니다. 앞에는
  `bootroot-e2e-local-` 또는 `bootroot-e2e-remote-`가 붙고, 잘리지 않습니다.
  프로젝트는 DNS 레이블 안에 들어갈 필요가 없기 때문입니다. 그래서 CI 길이의
  `GITHUB_RUN_ID` 아래에서는 인스턴스 이름에 허용되는 길이를 넘어섭니다.
  프로젝트는 `COMPOSE_PROJECT_NAME`으로 내보내져 바이너리에 전달되며, 이
  변수는 프로젝트에 한해서만 `--instance-name`보다 우선합니다. 따라서 실행
  안의 모든 `bootroot` 호출이 스크립트 자신의 `docker compose` 호출과 같은
  프로젝트를 대상으로 삼습니다. 실행은 그 프로젝트를 가정하지 않고 실제
  컨테이너의 `com.docker.compose.project` 레이블에서 다시 읽어 확인합니다.
- 비어 있는 `127.0.0.1` 포트 네 개를 고르고 `--postgres-host-port`,
  `--openbao-host-port`, `--stepca-host-port`, `--http01-admin-host-port`로
  `infra install`에 넘깁니다. 그래야 설치가 쓰는 `.env`에 기록되어, 같은
  실행의 이후 `bootroot` 호출이 모두 같은 포트를 해석합니다.
- `BOOTROOT_HTTP01_IMAGE`를 `bootroot-http01-responder:<인스턴스>`로
  내보냅니다. `docker-compose.yml`이 빌드하는 이미지는 응답기 하나뿐이고 그
  `image:`가 빌드 결과가 기록되는 태그이기 때문입니다. 배포된 기본값 그대로
  두면 두 실행이 같은 태그에 번갈아 쓰게 되고, 실행이 HTTP-01 DNS 별칭을
  적용하려고 응답기를 다시 만들 때 그 태그를 다시 해석해 다른 실행의 빌드로
  기동합니다. 실행은 끝날 때 그 태그를 제거합니다. `down`은 컨테이너를 지울
  뿐 이미지는 지우지 않습니다.
- 인스턴스, 프로젝트, 이미지, 포트 네 개를
  `<아티팩트 디렉터리>/run-identity.json`에 기록하므로 실패한 실행도 나중에
  읽을 수 있습니다.

### `hosts` 모드는 여전히 한 번에 하나만 실행됩니다

실행이 추가하는 entry는 고정된 호스트 이름(`stepca.internal`,
`responder.internal`)을 키로 삼고 고정된 마커 리터럴로 제거되며, `/etc/hosts`를
고쳐 쓰는 일은 머신 전체가 공유하는 한 파일에 대한 잠금 없는
읽기-수정-쓰기입니다. 마커 철자를 바꾼다고 어느 쪽도 해결되지 않습니다.

이 모드는 지금까지 우연히, 오직 우연히 직렬화되어 있었습니다. 두 실행은 그
파일에 닿기 훨씬 전에 Compose 프로젝트, 컨테이너 이름, 포트에서 먼저
충돌했기 때문입니다. 이제는 그것을 막는 것이 없고, 두 실행이 그 파일에서 서로에게
하는 일은 요란하지 않고 조용합니다. 두 번째 실행은 호스트 이름이 이미 있는 것을
보고 아무것도 추가하지 않으며, 그다음 첫 번째 실행의 정리가 두 마커 줄을 모두
지워 버립니다. 두 번째 실행이 아직 그 이름으로 해석하고 있는 동안에 말입니다.

그래서 직렬화를 물려받는 대신 명시합니다. `hosts` 모드 실행은 `sudo` 검사를
마친 뒤 첫 수정 전에 `/etc/hosts` 자체에 배타적 `flock(2)`을 걸고, 자신의
entry를 모두 지운 뒤에 놓습니다. 두 번째 실행은 파일에 손대기 전에 그 지점에서
거부되며, 알아낼 수 있는 경우에는 어느 실행이 쥐고 있는지도 알려 줍니다. 거부된
실행이나 잠금을 잡기 전에 실패한 실행은 끝날 때 `/etc/hosts`를 건드리지
않습니다. 정리 시의 고쳐 쓰기는 그 스크립트의 마커가 붙은 줄을 모두 지우므로,
어느 실행의 entry인지 구별할 수 없기 때문입니다.

잠금의 대상이 곧 보호 대상이라는 것이 이 설계의 전부입니다. 두 가지 성질이
그것을 떠받치며, 각각이 다른 쪽으로는 막지 못하는 실패를 막습니다.

소유권은 커널의 것이고 실행이 사는 동안 그대로 유지되므로 오래된 잠금이라는
것이 없습니다. `SIGKILL`로 종료된 실행은 `/etc/hosts`를 쓸 수 없게 되는 바로
그 순간에 잠금을 놓고, 다음 실행은 회수할 것도 판단할 것도 없이 그것을
가져갑니다. 이것이 "이 경로가 존재한다"를 소유권으로 삼는 잠금 파일로는 할 수
없는 일입니다. 그런 잠금을 회수한다는 것은 조금 전에 읽은 pid를 근거로 파일을
지운다는 뜻인데, 그 사이에 같은 오래된 잠금에 도달한 두 번째 실행이 그것을
가져갈 수 있고, 그러면 회수는 살아 있는 실행의 잠금을 없애 두 실행이 모두
자기가 뮤텍스를 쥐었다고 믿으며 `/etc/hosts`를 고치게 됩니다.

그리고 그 inode는 누구도 바꿔치기할 수 없습니다. `flock(2)`이 잠그는 것은
inode이고, 경로가 어느 inode를 가리키는지는 아무도 그것을 바꾸지 않는 동안에만
유지됩니다. 그래서 누구나 쓸 수 있는 `/tmp`의 예측 가능한 이름에 하네스가 만든
잠금 파일은 쪼개질 수 있는 뮤텍스입니다. 심볼릭 링크를 거부하는 검사와 그
뒤의 `open`은 두 번의 호출이고, 머신의 누구든 그 사이에 링크를 심을 수
있습니다. 한 실행은 링크가 가리키는 것을 잠그고, 링크가 다시 평범한 파일로
바뀐 뒤 도착한 다음 실행은 다른 inode를 잠그면서 첫 실행이 쥐고 있다고 믿는
뮤텍스를 가져갑니다. `O_NOFOLLOW`는 이 틈을 좁힐 뿐 닫지 못합니다. sticky
`/tmp`에서 남이 소유한 파일은 두 실행의 `open` 사이에 그 소유자가 지우고 다시
만들 수 있기 때문입니다. `/etc/hosts`는 root의 디렉터리에 있으므로 권한 없는
사용자가 그 경로에 다른 inode를 놓을 수 없고, 그것을 잠그는 실행은 곧 그것을
수정할 실행입니다.

이 잠금은 아무것도 만들지 않고, 쓰지 않으며, 모드를 바꾸지 않습니다. 여는
방식은 읽기 전용인데, 이는 `flock(2)`에 필요한 전부이자 `sudo` 없이 어떤
실행이든 `/etc/hosts`에 가질 수 있는 전부이며, 파일이 없을 때 스스로 만들어 낸
무언가를 잠그는 대신 거부하게 만드는 것이기도 합니다. 하네스 자신의 수정은 그
inode를 유지합니다(파일 위에 `cp`, 그 위에 `tee -a`, 이름 바꾸기는 없음).
따라서 시작할 때 잠근 대상이 끝날 때 수정하고 있는 대상과 같습니다. 이 모드가
이미 요구하는 `sudo -n` 외에 이 잠금이 따로 요구하는 권한은 없습니다.

누가 쥐고 있는지는 아래의 실행 마커 디렉터리에 따로 기록되며 참고용입니다.
살아 있는 프로세스를 가리키는 라벨은 그 실행이 쥐고 있다는 뜻이고, 종료된
실행이 남긴 라벨은 없는 것으로 읽히며, 다른 사용자의 라벨은 이 실행이 읽을 수
없는 그 사용자의 디렉터리에 있습니다. 그럴 때 거부 메시지는 엉뚱한 실행을
지목하는 대신 그렇다고 말합니다. 그 라벨에서 읽어 무언가에 사용하는 값은
없습니다.

실행이 시작한 모든 자식이 그 서술자를 물려받으므로, 하네스는 자신이 띄우는
`bootroot-agent` 데몬에 대해 그것을 닫습니다(`9>&-`). 종료된 실행보다 오래
사는 데몬이 있으면 그 잠금을 계속 쥐고 있게 되기 때문입니다.

잠금을 잡으려면 `flock(1)`, `perl`, `python3` 가운데 호스트에 있는 것이 이
순서로 필요합니다. Linux 러너에는 셋 다 있고 macOS에는 뒤의 둘이 있습니다.
셋 다 없는 호스트에서는 `hosts` 모드가 거부되며, 무엇을 설치해야 하는지
알려 줍니다.

잠금 하나가 두 하네스를 모두 덮습니다. 둘 다 같은 호스트 이름 두 개를 추가하므로
로컬 실행과 원격 실행은 로컬 실행 두 개와 똑같이 서로를 덮어씁니다. 이 잠금은
실행 마커 디렉터리와 달리 사용자별이 아니라 머신 전체입니다. `/etc/hosts`가
그렇기 때문입니다.

`no-hosts` 실행은 잠금을 잡지 않으며 영향을 받지 않습니다. 라이프사이클 실행
두 개가 동시에 필요하면 그 모드를 쓰십시오.

### 종료된 실행을 수거합니다

고유한 이름은 종료된 실행을 우연히 정리해 주던 효과를 잃게 합니다. 어떤
것도 그 잔여물과 같은 이름을 다시 갖지 않으므로, 이후 어떤 실행도 시작할 때
그것을 정리하지 않고, 그대로 두면 머신이 켜져 있는 내내 쌓입니다.

그래서 각 실행은 자신의 생존을 명시적으로 기록합니다. 시작할 때
`${TMPDIR:-/tmp}/bootroot-e2e-runs-<uid>/<인스턴스>`에 자신의 pid와 Compose
프로젝트를 쓰고, 끝날 때 그 파일을 지웁니다. 지우는 것은 오직 자신의 pid를
기록한 파일뿐이며, 자신의 정리가 아무것도 남기지 않았을 때뿐입니다. 어떤
작업을 하기 전에 그 디렉터리의 모든 마커를 읽어
pid가 살아 있는 것은 건너뛰고, 죽은 것은 그 인스턴스의 컨테이너 아홉 개와
응답기 이미지 태그, 그리고 그 프로젝트 레이블이 붙은 볼륨과 네트워크를
제거한 뒤 마커를 지웁니다.
완전히 수거하지 못한 마커는 남으므로, 남은 것을 방치하지 않고 다음 실행이
다시 시도합니다.

재사용된 pid는 죽은 실행의 컨테이너를 한 번 더 살려 둘 수 있지만 이는
받아들일 수 있습니다. 다음 실행이 수거하고, 잘못 제거되는 것은 없습니다.
이 수거는 접두사나 와일드카드로 일치시키지 않습니다. `bootroot-*`는 같은
호스트의 실제 기본 아이덴티티 설치본까지 닿기 때문이며, 따라서 실행이
기록한 인스턴스에만 손댈 수 있습니다.

이 제거는 모두 마커에서 읽어 낸 값으로 이루어지므로, 수거의 범위를 정하는
것은 결국 어떤 마커를 처리하느냐입니다. 마커는 두 값이 모두 같은 파생
네임스페이스 안에 있을 때만 인정됩니다. 파일 이름은 `e2e-local-` 또는
`e2e-remote-`로 시작하는 인스턴스여야 하고, `project` 항목은 그에 대응하는
`bootroot-e2e-local-` 또는 `bootroot-e2e-remote-`로 시작하는 Compose
프로젝트여야 합니다. 그 밖의 것 — 예전 명명 규칙으로 남은 마커, 손으로 만든
파일, 같은 경로를 골라 쓴 다른 도구가 남긴 절반짜리 기록 — 은 보고만 하고
발견한 그대로 둡니다. 수거하지도, 지우지도 않습니다. 기본 아이덴티티가 닿을
수 없는 이유는 그것을 가리키는 마커가 없어서가 아니라 구조적으로 표현할 수
없기 때문입니다. `bootroot`는 어떤 접두사로도 만들어지지 않으므로, 이름이
`bootroot`이고 `project=bootroot`에 죽은 pid를 기록한 파일이 있어도 실제
설치본의 컨테이너, 볼륨, 네트워크, `:latest` 응답기 이미지 어느 것도 수거의
표적이 될 수 없습니다. 같은 짝짓기 규칙은 마커를 쓸 때도 강제되므로, 표
바깥의 아이덴티티를 가진 실행은 이후 어떤 수거도 하지 못할 것을 설치하기
전에 멈춥니다.

이 디렉터리는 사용자별이며 `0700`으로 만들어지고, 자신이 소유하지 않은
디렉터리는 거부합니다. 마커의 파일 이름은 수거가 정확한 컨테이너 이름으로
철거할 인스턴스이므로, 그곳에 쓸 수 있는 사람은 이후 실행이 무엇을 제거할지
고르는 셈이 됩니다. 네임스페이스 검사는 그 옆이 아니라 그 뒤에 섭니다.
소유권이 말해 주는 것은 다른 사용자가 마커를 쓰지 않았다는 사실이지, 이
하네스가 썼다는 사실이 아니기 때문입니다. 그 경로가 심볼릭 링크이면 따라가지 않고 곧바로 거부합니다.
소유권 검사는 링크를 볼 수 없기 때문입니다. `-L`을 제외한 셸 검사는 모두 링크의
대상을 보므로, 이 사용자가 소유한 디렉터리를 가리키는 링크는 소유권 검사를
통과하면서 애초에 마커가 아니었던 파일들을 수거에 넘기게 됩니다.
경로에 들어가는 uid는 `$TMPDIR`가 macOS에 이미 주는
분리를 리눅스에도 주며, 덕분에 두 번째 사용자가 거부당하는 대신 두 사용자가
한 호스트에서 하네스를 실행할 수 있습니다.

`hosts` 모드 실행이 잠금을 쥐고 있다는 기록도 여기에 남습니다. 인스턴스가
가질 수 없는 이름(`hosts-lock-holder.label`)이라 수거가 그것을 실행으로 읽는
일은 없습니다. 그 기록이 머신 전체 경로가 아니라 이곳에 있는 이유는 잠금이
더는 그런 경로에 있지 않은 이유와 같습니다. 누구나 쓸 수 있는 디렉터리의
예측 가능한 이름은, 남이 심어 둔 링크가 가리키는 곳이 어디든 실행의 쓰기가
그것을 잘라 버리게 되는 경로이기 때문입니다.

`scripts/validate-e2e-run-scope.sh`가 Docker 없이 이름 생성, 마커, 수거,
`hosts` 잠금을 모두 확인하며, CI의 `check` 잡에서 실행됩니다. 그 잡이 이미
갖춘 것 외에는 아무것도 필요하지 않고, 마커 디렉터리와 `hosts` 잠금을 자신이
만든 임시 디렉터리로 돌려놓으므로 러너의 `/etc/hosts`도 다른 잡이 쥔 것도
건드리지 않습니다. 이 스크립트가 확인하는 내용은 E2E 매트릭스에서는 보이지
않습니다. 러너마다 빈 호스트에서 한 번씩만 실행하므로, 이름 생성이 충돌하기
시작하거나 수거가 자기 실행 너머까지 손을 뻗기 시작해도 모든 갈래가 초록으로
남습니다.

### 남은 컨테이너는 실행이 시작되기 전에 실패시킵니다

나머지 하네스는 기본 아이덴티티로 설치하므로, 컨테이너 이름은 compose
디렉터리의 `.env`에 기록된 값을 따릅니다. 설치가 다른 값을 기록하지 않았다면
`bootroot-*`입니다. 라이프사이클 스크립트 두 개는 위에서 만든 인스턴스로
설치하고 같은 확인에 그 이름을 넘깁니다. 어느 쪽이든 이름은 Docker 데몬
전체에서 고유하므로 같은 이름을 쓰는 실행 두 개, 또는 그런 실행 하나와 실제
설치본은 한 호스트를 공유할 수 없습니다. `up` 시점에 `container_name`이
충돌합니다.

그래서 각 하네스는 어떤 작업도 하기 전에, 해석된 인스턴스 이름으로
bootroot가 만드는 아홉 개 컨테이너 이름
(`-openbao`, `-postgres`, `-ca`, `-http01`, `-prometheus`, `-grafana`,
`-grafana-public`, `-openbao-agent-stepca`, `-openbao-agent-responder`)이
하나도 없음을 먼저 확인합니다. `SIGKILL`로 종료된 실행은 자신의 cleanup에
도달하지 못하며, 그렇게 남은 컨테이너에는 이후 어떤 실행도 조회하지 않을
Compose 프로젝트 레이블이 붙어 있습니다. 확인이 레이블이 아니라 이름으로
이루어지는 이유입니다. 실패 메시지는 발견한 컨테이너와 그것을 제거하는
`docker rm -f` 명령을 함께 알려 줍니다. 그 명령을 실행하기 전에, 종료된
실행이 남긴 잔여물인지 필요한 설치본인지 먼저 확인하세요.

이 확인은 실행 시작 시점의 정리보다 **뒤가 아니라 앞**에 옵니다. 그
정리는 같은 호스트의 실제 설치본이 함께 쓰는 Compose 프로젝트에 대한
`down -v --remove-orphans`이므로, 먼저 실행하면 그 설치본을 볼륨까지
지워 버리고 확인은 방금 자신이 비운 데몬을 읽게 됩니다. 그런 설치본과
종료된 실행이 남긴 잔여물은 무엇으로도 구분할 수 없기에(그래서 메시지가
직접 확인하라고 요청합니다) 하네스는 둘 중 어느 것도 제거하지 않습니다.
확인을 통과한 뒤에야 하네스는 스택을 자기 것으로 넘겨받습니다. 뒤따르는
정리는 확인이 보지 않는 볼륨, 네트워크, 고아 컨테이너를 위한 것이며, 그
지점 이전에는 EXIT 트랩도 아무것도 제거하지 않으므로 확인에서 멈춘
실행은 호스트를 발견한 그대로 남겨 둡니다.

같은 확인은 `cleanup`에서도 한 번 더 실행됩니다. 거기서 발견된 잔여물은
실행을 실패시키지만(자기 쓰레기를 남기는 하네스는 고장 난 것입니다),
이미 다른 이유로 실패한 실행의 상태를 덮어쓰지는 않습니다. 정리 명령의
출력은 실행 로그(`<아티팩트 디렉터리>/run.log`, `run.log`가 없는
하네스에서는 `runner.log`)로 갑니다. 아무것도 지우지 못한 정리와 전부
지운 정리를 구분할 수 있어야 하기 때문입니다.

조회할 수 없는 데몬은 깨끗한 호스트가 아닙니다. 두 확인 모두 데몬이 가진
것을 목록으로 조회하며(기본 아이덴티티 하네스는 컨테이너 이름으로,
실행 범위 하네스는 `com.docker.compose.project` 레이블로), 그 조회가
실패하면 확인 자체가 Docker의 오류 메시지와 함께 실패합니다. 실패한
조회를 "아무것도 없음"으로 읽으면 시작 시점의 확인을 통과하고, 의도적으로
치명적이지 않게 둔 시작 정리의 `|| true`도 지나쳐, 결국 이 확인이 없애려던
바로 그 혼란스러운 중간 실패로 다시 나타납니다.

`scripts/validate-e2e-leftover-check.sh`가 이 모든 동작을 Docker 없이
검증하며, CI의 `check` 잡에서 실행됩니다.

확장 워크플로는 다음을 검증합니다.

- baseline 경합/스케일 동작
- 반복 장애/복구 동작
- 회전 스케줄 동등성(`systemd-timer`, `cron`)
- CA 키 회전 장애/복구(5개 장애 주입 시나리오)
- 인프라 라이프사이클(전체 로컬 전달 왕복)

주요 스크립트:

- `scripts/impl/run-extended-suite.sh`

## 시나리오별 구성과 실행 단계

이 섹션은 다른 메뉴의 핵심 맥락을 의도적으로 다시 설명합니다.
이 페이지 하나만 보고도 CI/E2E 시나리오를 이해하고 재현할 수 있도록 구성했습니다.

### 1) 로컬 전달 E2E 시나리오 (`no-hosts`)

구성:

- `scripts/impl/run-local-lifecycle.sh` 기반 단일 머신 시나리오
- Docker Compose에서 `openbao`, `postgres`, `step-ca`, `bootroot-http01` 실행
- 서비스는 `--delivery-mode local-file`로 추가
- 이 시나리오의 서비스 구성(총 2개): `edge-proxy`, `web-app`
- 해석 모드는 `no-hosts` (`/etc/hosts` 수정 없음)
- `bootroot init`은 `--secret-id-ttl 168h`로 실행되며, `service add` 이후
  `service-role-secret-id-ttl` 단계가 `web-app` 서비스 역할과 그
  `secret_id`의 실효 TTL을 OpenBao에서 다시 읽어 확인합니다(각각 `604800`초)

목적:

- 기본 same-machine 온보딩 경로를 end-to-end로 검증
- `bootroot init` -> `service add` -> `verify` 흐름 검증
- same-machine 경로에서 회전 후 재발급 동작 검증

실행 단계:

1. `infra-up`: Compose 서비스 기동 및 readiness 대기
2. `init`: `bootroot init --summary-json` 실행 후 JSON에서 런타임 AppRole
   자격증명 파싱
3. `service-add`: 두 서비스를 `local-file` 모드로 추가
4. `verify-initial`: 초기 인증서 발급/검증 후 fingerprint 스냅샷 저장
5. `issue-unaliased-name`: 별칭이 없고 step-ca 컨테이너에서 해석되지 않는
   이름으로 인증서를 발급받아, step-ca가 이름 해석이 아니라
   리스폰더(`HTTP_PROXY`)를 통해 HTTP-01을 검증함을 증명
6. `infra-up-after-init`: 초기화된 배포 위에서 `bootroot infra up`을
   실행하고, 다시 생성된 리스폰더에 렌더링된 설정이 여전히 마운트되어
   선택되어 있는지 검증
7. `verify-after-infra-up`: 인증서를 다시 발급/검증하여 `infra up` 이후에도
   리스폰더가 배포의 HMAC을 수락함을 증명
8. `rotate-infra-secret-id`: 전용 `infra_rotate` 자격증명으로
   stepca/responder 인프라 AppRole secret_id를 회전한 뒤,
   `runtime_rotate` 자격증명이 인프라 역할 경로에서 거부되는지 검증
9. `rotate-openbao-recovery`: OpenBao 루트 토큰 수동 회전
10. `bootstrap-after-openbao-recovery`: remote bootstrap 재실행으로
   AppRole 기반 접근 연속성 검증
11. `rotate-responder-hmac`: 회전 실행 후 재발급 강제
12. `verify-after-responder-hmac`: 재검증 및 fingerprint 변경 확인
13. `cleanup`: 로그/아티팩트 수집 후 Compose 정리

실제 실행 명령(스크립트 발췌):

```bash
# 1) infra-install (.env 생성, 컨테이너 시작)
bootroot infra install --compose-file "$COMPOSE_FILE"

# 2) init
# DB 자격 증명은 infra install이 생성한 .env에서 자동으로 읽힙니다.
# POSTGRES_HOST와 POSTGRES_PORT는 스크립트에서 설정하여
# host-mapped 포트를 통해 연결합니다.
# 모든 프롬프트를 각자의 전용 플래그로 답하고 stdin을 닫아서 실행하므로,
# 파이프로 넘기는 답변 순서에도 남아 있는 파일에도 의존하지 않습니다.
# 대상 파일이 없는 overwrite 플래그는 아무 일도 하지 않습니다. init은
# EOF를 답으로 읽지 않고 실행을 실패시킵니다.
BOOTROOT_LANG=en bootroot init \
  --compose-file "$COMPOSE_FILE" \
  --secrets-dir "$SECRETS_DIR" \
  --summary-json "$INIT_SUMMARY_JSON" \
  --enable auto-generate,show-secrets,db-provision \
  --no-eab \
  --save-unseal-keys \
  --overwrite-password \
  --overwrite-ca-json \
  --overwrite-state \
  --confirm-db-provision \
  --db-user "step" \
  --db-name "stepca" \
  --responder-url "$RESPONDER_URL" </dev/null

# 3) service-add
# 서로 다른 로컬 서비스는 각자 자신의 에이전트 설정을 사용합니다
# (서비스마다 데몬 하나, [openbao] AppRole 아이덴티티 하나).
bootroot service add --registration-id edge-proxy --service-name edge-proxy \
  --delivery-mode local-file --agent-config "$EDGE_AGENT_CONFIG"
bootroot service add --registration-id web-app --service-name web-app \
  --delivery-mode local-file --agent-config "$WEB_AGENT_CONFIG"

# 4) verify-initial / 7) verify-after-infra-up / 12) verify-after-responder-hmac
bootroot verify --registration-id edge-proxy --agent-config "$EDGE_AGENT_CONFIG"
bootroot verify --registration-id web-app --agent-config "$WEB_AGENT_CONFIG"

# 5) issue-unaliased-name
# 이 이름은 어떤 별칭 목록에도 없습니다. step-ca에서 해석되지 않아야 하고,
# 리스폰더의 서비스 이름은 해석되어야 합니다(getent가 없어서 통과하는 일을
# 막기 위한 양성 대조)
docker exec "${RUN_INSTANCE}-ca" getent hosts bootroot-http01
! docker exec "${RUN_INSTANCE}-ca" getent hosts \
  001.edge-proxy.unaliased-01.trusted.domain
# hostname = "unaliased-01"과 별도의 cert/key 경로를 가진 edge 에이전트
# 설정 사본
bootroot-agent --config "$UNALIASED_AGENT_CONFIG" \
  --eab-file "$SECRETS_DIR/services/edge-proxy/eab.json" --oneshot
openssl x509 -in "$UNALIASED_CERT" -noout -ext subjectAltName

# 8) rotate-infra-secret-id
# init summary에서
#   infra_rotate: role_id/secret_id
bootroot rotate --compose-file "$COMPOSE_FILE" \
  --openbao-url "http://127.0.0.1:8200" \
  --auth-mode approle \
  --approle-role-id "$INFRA_ROTATE_ROLE_ID" \
  --approle-secret-id "$INFRA_ROTATE_SECRET_ID" \
  --yes approle-secret-id --infra stepca   # 이후 --infra responder
# 부정 검증: 같은 명령을 runtime_rotate 자격증명으로 실행하면
# permission denied로 실패해야 합니다

# 9) rotate-openbao-recovery (명시적 수동 실행)
bootroot rotate --compose-file "$COMPOSE_FILE" \
  --openbao-url "http://127.0.0.1:8200" \
  --root-token "$INIT_ROOT_TOKEN" \
  --yes \
  openbao-recovery \
  --rotate-root-token \
  --output "$OPENBAO_RECOVERY_OUTPUT_FILE"

# 11) rotate-responder-hmac
# init summary에서
#   runtime_service_add: role_id/secret_id
#   runtime_rotate: role_id/secret_id
bootroot rotate --compose-file "$COMPOSE_FILE" \
  --openbao-url "http://127.0.0.1:8200" \
  --auth-mode approle \
  --approle-role-id "$RUNTIME_ROTATE_ROLE_ID" \
  --approle-secret-id "$RUNTIME_ROTATE_SECRET_ID" \
  --yes responder-hmac
```

### 2) 로컬 전달 E2E 시나리오 (`hosts`)

구성:

- 위와 동일한 스크립트/토폴로지 사용
- `no-hosts`와 동일한 서비스 구성: `edge-proxy`, `web-app`
- 해석 모드는 `hosts`
- 스크립트가 `stepca.internal`, `responder.internal` 임시 host entry를
  추가/삭제 (`sudo -n` 필요)
- 두 라이프사이클 스크립트를 통틀어 `hosts` 모드 실행은 한 번에 하나입니다.
  두 번째 실행은 첫 실행이 `/etc/hosts`에 쥔 `flock(2)`에서 거부됩니다

목적:

- `hosts` 이름 해석 경로 검증
- `/etc/hosts` 기반 이름 해석에서 발생하는 문제 조기 탐지

실행 단계:

1. 머신 전체 `hosts` 잠금을 잡은 뒤 `stepca.internal`, `responder.internal`
   host entry 추가
2. `issue-unaliased-name`을 포함해 `no-hosts`와 동일한 전체 흐름 phase
   실행. 이 phase가 발급받는 이름은 `/etc/hosts`에도 추가되지 않으므로, 이
   모드에서도 리스폰더를 통한 검증을 증명
3. cleanup에서 임시 host entry 제거

실제 실행 명령(스크립트 발췌):

```bash
# hosts 모드로 실행
RESOLUTION_MODE=hosts ./scripts/impl/run-local-lifecycle.sh

# 내부적으로 /etc/hosts 추가/정리
echo "127.0.0.1 stepca.internal ${HOSTS_MARKER}" | sudo -n tee -a /etc/hosts
echo "127.0.0.1 responder.internal ${HOSTS_MARKER}" | sudo -n tee -a /etc/hosts
sudo -n awk -v marker="$HOSTS_MARKER" 'index($0, marker) == 0 { print }' \
  /etc/hosts >"$tmp_file"
sudo -n cp "$tmp_file" /etc/hosts
```

### 3) 원격 전달 E2E 시나리오 (`no-hosts`)

구성:

- 한 번의 실행에서 두 workspace 사용:
  `control-node` (step-ca 머신 역할), `remote-node` (서비스 머신 역할)
- 서비스는 `--delivery-mode remote-bootstrap`으로 추가
- 이 시나리오의 서비스 구성(총 2개): `edge-proxy`, `web-app`
- 원격 bootstrap 반영은 `bootroot-remote bootstrap`으로 수행
- 해석 모드는 `no-hosts`

목적:

- remote-bootstrap 온보딩과 일회성 bootstrap 반영 방식 검증
- `secret_id` 자가 치유 검증: control node에서 `rotate approle-secret-id`
  실행 후, 실행 중인 `bootroot-agent` fast-poll 루프가 디스크의 자체
  `secret_id`를 갱신하여 원격에서의 수동 `apply-secret-id` / 재-bootstrap
  없이 계속 인증
- trust 자가 치유 검증: KV의 trust 업데이트 후 실행 중인 에이전트가
  fast-poll로 `[trust]` 핀과 `ca-bundle.pem`을 다시 렌더링하고 수동
  재-bootstrap 없이 계속 갱신
- `responder_hmac`의 bootstrap 재반영 및 원격 회전/복구 시퀀스 검증

실행 단계:

1. control node에서 `infra-up`, `init` 실행 후 summary JSON에서 런타임
   AppRole 자격증명 파싱
2. control node에서 `remote-bootstrap` 모드로 두 서비스 `service-add` 실행
3. bootstrap 재료(`role_id`, `secret_id`)를 remote node로 복사
4. `bootstrap-initial`: remote node에서 서비스별 `bootroot-remote bootstrap`
   실행
5. `verify-initial`: remote node에서 인증서 발급/검증
6. 자가 치유 주기(수동 재-bootstrap 없음): control node에서
   `rotate-secret-id`와 `rotate-trust-sync` 실행 후, `selfheal-<service>`가
   실행 중인 각 에이전트의 fast-poll 루프가 자체 `secret_id`를 갱신하고
   trust를 다시 렌더링함을 확인하며, 갱신된 자격증명으로 force-reissue
   왕복(`before-selfheal` -> `after-selfheal`)을 수행
7. `responder_hmac`는 여전히 bootstrap으로 전달:
   `rotate-responder-hmac` -> `bootstrap-after-responder-hmac` ->
   `verify-after-responder-hmac`
8. 각 단계 사이 인증서 fingerprint 변경 여부 확인

실제 실행 명령(스크립트 발췌):

```bash
# control node: infra-install / init / service-add
bootroot infra install --compose-file "$COMPOSE_FILE"
BOOTROOT_LANG=en bootroot init \
  --compose-file "$COMPOSE_FILE" --summary-json "$INIT_SUMMARY_JSON" \
  --enable auto-generate,show-secrets,db-provision \
  --no-eab --save-unseal-keys \
  --overwrite-password --overwrite-ca-json --overwrite-state \
  --confirm-db-provision \
  --db-user "step" --db-name "stepca" \
  --responder-url "$RESPONDER_URL" </dev/null
bootroot service add --registration-id edge-proxy --service-name edge-proxy \
  --delivery-mode remote-bootstrap --agent-config "$REMOTE_AGENT_CONFIG_PATH"
bootroot service add --registration-id web-app --service-name web-app \
  --delivery-mode remote-bootstrap --agent-config "$REMOTE_AGENT_CONFIG_PATH_2"

# remote node: bootstrap (서비스별)
bootroot-remote bootstrap --openbao-url "http://127.0.0.1:8200" \
  --registration-id "$SERVICE_NAME" \
  --service-name "$SERVICE_NAME" \
  --role-id-path "$role_id_path" --secret-id-path "$secret_id_path" \
  --agent-config-path "$REMOTE_AGENT_CONFIG_PATH" \
  --output json

# control node: secret_id 회전 + trust 업데이트를 KV에 게시
bootroot rotate --yes approle-secret-id --registration-id edge-proxy
bootroot rotate --yes approle-secret-id --registration-id web-app
# remote node: 수동 재반영 없음. 실행 중인 bootroot-agent fast-poll 루프가
# 자체 secret_id를 갱신하고 trust를 다시 렌더링하며, 이후 force-reissue
# --wait 왕복으로 갱신된 자격증명으로 동작함을 증명(selfheal-<service> 단계).

# responder_hmac는 여전히 bootstrap으로 전달
bootroot rotate --yes responder-hmac
bootroot-remote bootstrap ...  # 서비스별 responder_hmac 재반영
```

### 4) 원격 전달 E2E 시나리오 (`hosts`)

구성:

- 위 원격 전달 E2E 시나리오와 동일한 control-node/remote-node 모델
- remote `no-hosts`와 동일한 서비스 구성: `edge-proxy`, `web-app`
- 해석 모드는 `hosts`
- 스크립트가 임시 `/etc/hosts` entry를 추가/정리
- 두 라이프사이클 스크립트를 통틀어 `hosts` 모드 실행은 한 번에 하나입니다.
  이 스크립트와 `run-local-lifecycle.sh`는 같은 호스트 이름 두 개를 추가하며
  잠금 하나를 공유합니다

목적:

- hosts 기반 이름 해석에서 remote-bootstrap 전체 흐름 검증
- remote sync/verify 단계의 해석 모드 의존 실패 탐지

실행 단계:

1. 머신 전체 `hosts` 잠금을 잡은 뒤 `stepca.internal`, `responder.internal`
   host entry 추가
    - `stepca.internal` entry 추가
    - `responder.internal` entry 추가
2. 원격 전달 E2E 시나리오의 phase 전체 실행
3. cleanup에서 임시 host entry 제거
    - `HOSTS_MARKER`가 붙은 행만 삭제

실제 실행 명령(스크립트 발췌):

```bash
# hosts 모드로 원격 전체 흐름 실행
RESOLUTION_MODE=hosts ./scripts/impl/run-remote-lifecycle.sh

# 내부적으로 /etc/hosts 추가/정리
echo "127.0.0.1 stepca.internal ${HOSTS_MARKER}" | sudo -n tee -a /etc/hosts
echo "127.0.0.1 responder.internal ${HOSTS_MARKER}" | sudo -n tee -a /etc/hosts
sudo -n awk -v marker="$HOSTS_MARKER" 'index($0, marker) == 0 { print }' \
  /etc/hosts >"$tmp_file"
sudo -n cp "$tmp_file" /etc/hosts
```

### 5) rotation/recovery matrix

구성:

- 스크립트: `scripts/impl/run-rotation-recovery.sh`
- 기본 시나리오 입력:
  `tests/e2e/docker_harness/scenarios/scenario-c-multi-node-uneven.json`

#### 서비스 구성(3개 노드, 총 8개 서비스)

- `node-a`: daemon-c1, daemon-c2, docker-c1
- `node-b`: daemon-c3, docker-c2, docker-c3
- `node-c`: daemon-c4, docker-c4

각 서비스에 대해 모든 회전 항목을 반복 검증합니다.

#### 회전 항목

- `secret_id,eab,responder_hmac,trust_sync`

목적:

- 항목별 회전 및 복구 동작 검증
- 단일 타깃 실패 주입 후 복구 검증
- 회전 후 재반영 검증

> **참고:** 이 회전/복구 매트릭스는 `secret_id`를 포함한 모든 회전 항목에
> `bootroot-remote bootstrap`을 일괄 사용합니다. 이전 `secret_id`가
> 테스트 기간 동안 유효하고, `bootstrap`과 `apply-secret-id` 모두 동일한
> 방식으로 인증하기 때문에 동작합니다. 운영 환경에서는 실행 중인
> `bootroot-agent`가 fast-poll 루프를 통해 운영자 개입 없이 `secret_id`와
> trust를 자가 치유하며, `apply-secret-id`는 호스트의 `secret_id`가 아직
> 유효할 때만 동작합니다([`secret_id`가 만료된 원격 호스트
> 복구](operations.md#recovering-a-remote-host-whose-secret_id-expired) 참조).
> 위의 원격 전달 라이프사이클 시나리오가 이 자가 치유 경로를 직접 검증합니다.

실행 단계(항목별 반복):

1. control node에서 대상 항목 회전
2. 각 remote node에서 `bootroot-remote bootstrap` 실행하여 재반영
3. 회전 후 인증서 발급이 정상 동작하는지 검증
4. 실패 cycle: 특정 서비스 실패 주입 후 복구 확인
5. 복구 cycle: 재회전/재반영 후 정상 동작 확인

실제 실행 명령(스크립트 발췌):

```bash
# 시나리오 실행
./scripts/impl/run-rotation-recovery.sh

# 회전/verify 루프에서 사용하는 핵심 명령
bootroot rotate --yes approle-secret-id --registration-id "$service"
bootroot-remote bootstrap --registration-id "$service" --service-name "$service" ...
bootroot verify --registration-id "$service" --agent-config "$agent_config_path"
```

### 6) CA 키 회전 장애/복구

구성:

- 스크립트: `scripts/impl/run-ca-key-rotation-recovery.sh`
- Docker Compose 인프라 기반 단일 머신
- 서비스 구성(총 3개): `edge-proxy` (`local-file`),
  `web-app` (`local-file`), `edge-proxy` (`remote-bootstrap`)
- 5개 장애 주입 시나리오를 동일 인프라에서 순차 실행

목적:

- `bootroot rotate ca-key`가 인프라 장애 후 올바르게 이어서
  진행되는지 검증
- CA 키 회전 중 mTLS가 중단되지 않는지 검증
- `rotation-state.json` 멱등 phase 추적 검증
- `--skip reissue`, `--force`, `--cleanup` 플래그 동작 검증
- 활성 회전 중 `trust-sync` 충돌 방지 검증

#### 시나리오

시나리오 1 — Phase 3 장애(OpenBao 접근 불가):

1. OpenBao 컨테이너 중지 → Phase 3(가산적 trust 기록) 실패
2. `rotate ca-key` 실행 → 실패 기대
3. 서비스 정상 동작 확인(cert 미변경, step-ca 실행 중)
4. OpenBao 재시작 후 회전 재실행 → 이어서 완료
5. 강제 재발급 후 새 인증서 검증

시나리오 2 — Phase 4 장애(step-ca 제거):

1. step-ca 컨테이너 제거 → Phase 4(재시작) 실패
2. `rotate ca-key` 실행 → Phase 0-3 성공, Phase 4 실패
3. 서비스 정상 동작 확인(전이 trust 활성)
4. step-ca 복구 후 회전 재실행 → 이어서 완료
5. 강제 재발급 후 새 인증서 검증

시나리오 3 — Phase 5 부분 재발급:

1. `rotate ca-key --skip reissue` 실행 → Phase 6 중단(미이전 서비스)
2. 서비스 1개(edge-proxy)만 강제 재발급
3. 기존 cert(web-app)과 신규 cert(edge-proxy) 모두 동작 확인
4. 나머지 서비스 강제 재발급
5. `--force`로 회전 재실행 → 완료

시나리오 4 — Phase 6 진입 차단:

1. `rotate ca-key --skip reissue` 실행 → Phase 6 차단
2. 오류 출력에 미이전 서비스 이름 포함 확인
3. `--force`로 재실행 → Phase 6 경고와 함께 완료
4. 강제 재발급 후 검증

시나리오 5 — 활성 회전 중 trust-sync 충돌:

1. step-ca 중지로 회전 중간에 중단 → 활성 회전 생성
2. `rotation-state.json` 존재 확인
3. `trust-sync` 실행 → 회전 진행 중 오류로 중단 기대
4. step-ca 복구 후 회전 완료
5. 전체 서비스 검증

실제 실행 명령(스크립트 발췌):

```bash
# AppRole 인증을 사용한 rotate ca-key 래퍼
bootroot rotate \
  --compose-file "$COMPOSE_FILE" \
  --openbao-url "http://${STEPCA_HOST_IP}:8200" \
  --auth-mode approle \
  --approle-role-id "$RUNTIME_ROTATE_ROLE_ID" \
  --approle-secret-id "$RUNTIME_ROTATE_SECRET_ID" \
  --yes \
  ca-key --skip reissue --force --cleanup

# Docker 조작을 통한 장애 주입
docker compose -f "$COMPOSE_FILE" stop openbao
docker compose -f "$COMPOSE_FILE" rm -sf step-ca
```

### 7) extended workflow 케이스

구성:

- 스크립트: `scripts/impl/run-extended-suite.sh`
- 케이스: `scale-contention`, `failure-recovery`, `runner-timer`, `runner-cron`,
  `ca-key-recovery`, `infra-lifecycle`
- 케이스 결과는 `extended-summary.json`에 집계
- 서비스 구성: 각 케이스가 사용하는 하위 시나리오/스크립트 구성을 그대로 상속하며,
  scale/contention, failure/recovery 케이스는 복수 서비스를 포함

목적:

- 무거운 stress/recovery 검증을 PR 필수 경로 밖에서 수행
- 회전 스케줄 동등성(`systemd-timer`, `cron`) 검증
- 더 긴 cycle/time window에서 반복 안정성 검증

실행 단계:

1. 케이스별로 독립 실행하고 케이스별 `run.log` 저장
2. `phases.log`에 케이스 단위 `start/pass/fail` 기록
3. 전체 결과를 `extended-summary.json`으로 집계
4. 케이스 하나라도 `fail`이면 워크플로 실패 처리

실제 실행 명령(스크립트 발췌):

```bash
# 확장 스위트 실행
./scripts/impl/run-extended-suite.sh

# 케이스별 내부 호출
./scripts/impl/run-baseline.sh
./scripts/impl/run-rotation-recovery.sh
RUNNER_MODE=systemd-timer ./scripts/impl/run-harness-smoke.sh
RUNNER_MODE=cron ./scripts/impl/run-harness-smoke.sh
./scripts/impl/run-ca-key-rotation-recovery.sh
./scripts/impl/run-local-lifecycle.sh
```

## 로컬 사전검증 표준

푸시 전 확장 E2E를 제외한 기본 사전검증을 실행합니다.

CI 워크플로 동등 스크립트(`scripts/preflight/ci/`):

| 스크립트 | CI 워크플로 대응 |
| --- | --- |
| `scripts/preflight/ci/check.sh` | `ci.yml` → Quality Check |
| `scripts/validate-deploy-compose.sh` | `ci.yml` → Validate Deploy Compose |
| `scripts/validate-compose-instance-names.sh` | `ci.yml` → Validate Compose Instance Names |
| `scripts/validate-e2e-openssl-compat.sh` | `ci.yml` → Validate E2E OpenSSL Compatibility |
| `scripts/validate-e2e-leftover-check.sh` | `ci.yml` → Validate E2E Leftover Check |
| `scripts/validate-e2e-run-scope.sh` | `ci.yml` → Validate E2E Run Scope |
| `scripts/validate-e2e-mount-check.sh` | `ci.yml` → Validate E2E Mount Check |
| `scripts/preflight/ci/deploy-no-build-smoke.sh` | `ci.yml` → Deploy Compose No-Build Smoke |
| `scripts/preflight/ci/test-core.sh` | `ci.yml` → test-core |
| `scripts/preflight/ci/e2e-matrix.sh` | `ci.yml` → test-docker-e2e-matrix |
| `scripts/preflight/ci/e2e-extended.sh` | `e2e-extended.yml` → run-extended (선택/수동 예약 커버리지, 기본 실행기가 호출하지 않음) |

`deploy-no-build-smoke.sh`만은 CI를 흉내 낸 스크립트가 아닙니다.
`Deploy Compose No-Build Smoke` 단계가 이 파일을 그대로 실행하므로 CI와
어긋날 수 없습니다.

이 스크립트는 실행하는 동안 데몬이 공유하는 이미지 조회 태그를 바꿨다가
끝나면 되돌리므로 한 번에 하나만 실행됩니다. 같은 호스트에서 같은
사용자가 실행 중에 두 번째 실행을 시작하면 `docker` 명령을 하나도
실행하기 전에 거부됩니다. 앞선 실행이 끝난 뒤 다시 시작하세요. 잠금
파일은 `TMPDIR` 값과 관계없이
`/tmp/bootroot-deploy-smoke-<uid>/deploy-no-build-smoke.lock`이므로 서로
다른 셸이나 세션에서 시작한 실행도 같은 잠금을 두고 경합합니다. 그
디렉터리가 다른 사용자 소유이거나 다른 사용자가 쓸 수 있으면 스모크는
실행을 거부합니다. 다른 사용자나 같은 데몬을 쓰는 다른 호스트의 실행은
직렬화되지 않으므로 동시에 시작하지 마세요.

로컬 전용 스크립트(어느 CI 워크플로에서도 실행되지 않습니다):

| 스크립트 | 설명 |
| --- | --- |
| `scripts/preflight/extra/agent-scenarios.sh` | 에이전트 시나리오 |
| `scripts/preflight/extra/cli-scenarios.sh` | CLI 시나리오 |

전체 실행:

```bash
scripts/preflight/run-all.sh
```

로컬에서 `sudo -n`이 불가능하면:

- `scripts/preflight/ci/e2e-matrix.sh --skip-hosts`을 실행합니다.
- 이유: `hosts` 케이스는 실행 중 호스트 머신의 `/etc/hosts`를
  추가/복원해야 하며, 이 작업은 비대화식 관리자 권한(`sudo -n`)이
  필요합니다.
- 다만 이것만으로 매트릭스 전체를 실행할 수 있는 것은 아닙니다.
  `registrar-internal-init` 단계는 `bootroot init`을 root로 실행합니다.
  엔드포인트가 활성화된 `init`은 보호 대상 자격 증명 파일 다섯 개를
  `root:root`로 게시하며 그러지 못하면 어느 것도 게시하지 않으므로, 이 단계에는
  건너뛸 수 있는 비특권 형태가 없습니다. 아무것도 설치하기 전에 전제 조건
  블록에서 실패하며, `scripts/preflight/run-all.sh`도 함께 실패합니다. 비밀번호
  없는 sudo가 없는 머신에서는 이 시나리오를 아예 실행할 수 없습니다.

이는 로컬 제약 우회용입니다. CI에서는 `hosts` 케이스도 실행됩니다.

`--skip-hosts`는 매트릭스 실행 두 개가 한 호스트를 공유하게 해 주는 방법이기도
합니다. 매트릭스는 자신의 단계를 순서대로 실행하므로 한 실행이 스스로와 충돌할
일은 없지만, 첫 번째 실행이 `hosts` 단계 안에 있는 동안 두 번째 실행이 그 단계에
닿으면 기다리지 않고 잠금에서 거부됩니다. 나머지 단계는 모두 실행별 범위를
가지므로 영향을 받지 않습니다.

하네스는 호스트 도구 세 가지를 전제하며, 각 검사는 실행 도중이 아니라
사전 조건 블록에서 실패합니다.

- `run-reinit-recovery.sh`, `run-stepca-san.sh`,
  `run-openbao-tls-no-delta.sh`, `run-openbao-tls-reown.sh`,
  `run-secrets-owner.sh`, `run-openbao-user.sh`, `run-postgres-user.sh`,
  그리고
  `run-registrar-internal-init-e2e.sh`의 routable 모드의 bind host
  가드는 `ip`(iproute2)로, 없으면 `ifconfig`로 로컬 IPv4 주소를
  열거합니다. 둘 다 없는 호스트에는 그 사실을 그대로 알립니다.
  열거 자체가 불가능한 검사는 `OPENBAO_BIND_HOST` /
  `STEPCA_BIND_HOST` / `BIND_HOST`를 어떤 값으로 바꿔도 통과하지 않기
  때문입니다. 세 변수의 기본값 `172.17.0.1`은 Linux의 Docker 브리지 게이트웨이이며,
  그 인터페이스가 없는 환경(예: Docker Desktop)에서는 호스트가 실제로
  가진 주소로 지정합니다.
- `run-remote-lifecycle.sh`는 원격 에이전트의 TOML 설정을 `tomllib`으로
  읽으므로 `python3`이 3.11 이상이어야 합니다. 사전 조건 블록에서
  컨테이너를 띄우기 전에 import를 확인합니다.
- `PATH`에서 찾은 `openssl`은 `x509 -ext`를 지원해야 합니다.
  `run-stepca-san.sh`가 step-ca의 `subjectAltName`을 이 옵션으로 읽기
  때문입니다. 이 옵션은 OpenSSL 1.1.1에서 추가되었고, macOS가
  `/usr/bin/openssl`로 제공하는 LibreSSL 3.3.6에는 없습니다. 검사는
  구현체 이름이 아니라 옵션 지원 여부를 확인하며 찾은 실행 파일 경로를
  함께 알립니다. 해결 방법은 해당 옵션을 지원하는 `openssl`이 있는
  디렉터리를 `PATH` 앞에 두는 것입니다. `-ext`를 실제로 호출하는
  스크립트는 하나뿐이지만 `openssl`을 검사하는 스크립트가 모두 이
  검사를 수행합니다. 매트릭스의 모든 단계가 같은 호스트에서 실행되기
  때문입니다. 하니스가 OpenBao의 TLS 리스너와 리스폰더 admin API에 호스트의
  `openssl`과 `curl`로 접속하므로, 이 도구들도 X25519MLKEM768을 제시해야
  합니다(OpenSSL 3.5 이상).
  호스트 `openssl`은 ML-DSA-87도 지원해야 합니다(OpenSSL 3.5 이상).
  registrar 하니스는 호스트의 `python3` `ssl`
  모듈로 registrar 엔드포인트에 접속하므로, 이 모듈도 같은 그룹을 제시해야
  합니다(OpenSSL 3.5 이상).

## init 자동화 입출력 규칙

라이프사이클 스크립트는 `bootroot init --summary-json` 출력으로 자동화를
수행합니다. 사람용 요약 텍스트를 파싱해 토큰/시크릿을 추출하지 않습니다.
로컬 CLI 시나리오 실행도 같은 방식으로 `--summary-json`의 `.approles[]`에서
런타임 AppRole 자격증명을 사용합니다.
이 절차는 **테스트/자동화 편의용 규칙**이며, 운영 환경의 토큰 보관 정책을
대체하지 않습니다.

E2E가 사용하는 최소 머신 필드:

- `.approles[]` 항목 중:
  - `runtime_service_add` (`role_id`, `secret_id`)
  - `runtime_rotate` (`role_id`, `secret_id`)

E2E에서 OpenBao 언실/런타임 인증 사용 방식:

- E2E는 보통 `init` 단계에서 한 번 언실한 뒤 같은 실행 동안 재언실하지 않음
- 다시 언실이 필요한 경우는 OpenBao가 다시 `sealed` 상태가 되었을 때뿐임
  (예: 프로세스/컨테이너 재시작, 수동 seal, 복구 절차)
- 런타임 AppRole 자격증명은 `init-summary.json`의 `approles`에서 읽어
  `--auth-mode approle`로 `service add`/`rotate`에 전달
- 테스트 스크립트는 자격증명을 장기 저장하지 않고 실행 컨텍스트 변수로만 전달
- 요약 JSON 파일에는 root token/AppRole secret_id 등 민감 필드가 포함되므로
  아티팩트 보관 시 민감정보로 취급해야 함

운영 가이드:

- init summary JSON은 민감 아티팩트로 취급
- 로그에 원문 시크릿 출력 금지
- 시크릿 파일/디렉터리 권한 `0600`/`0700` 유지

## 원격 bootstrap 검증 기준

이 섹션의 목적은 "원격 bootstrap이 실제로 반영되었는지"를 E2E에서 어떤 기준으로
판정하는지 명확히 정의하는 것입니다.

검증 흐름:

1. control node의 `bootroot service add --delivery-mode remote-bootstrap`가
   목표 상태를 기록합니다.
2. remote node의 `bootroot-remote bootstrap`이 해당 상태를 읽어 로컬 파일/설정에
   반영합니다.
3. E2E는 bootstrap summary JSON 출력에서 모든 항목이 `applied`인지 확인합니다.

검증 항목(서비스별):

- `secret_id`
- `eab` (운영자가 EAB 자격증명을 프로비저닝하지 않은 경우 `skipped`로
  보고됩니다. 번들된 OSS step-ca 구성에서는 이것이 기본 동작입니다.)
- `responder_hmac`
- `trust_sync`

판정 규칙:

- 필수 bootstrap 항목은 summary 출력에서 `applied`, `unchanged`, 또는
  `skipped`(EAB만) 중 하나여야 함
- 회전 후 재반영이 정상 완료되어야 함 (회전/복구 매트릭스에서는 `bootstrap`
  사용, 운영 환경에서는 실행 중인 에이전트가 fast-poll로 `secret_id`/trust를
  자가 치유하며, `apply-secret-id`는 호스트의 `secret_id`가 아직 유효할 때만
  동작함 — [`secret_id`가 만료된 원격 호스트
  복구](operations.md#recovering-a-remote-host-whose-secret_id-expired) 참조)
- 하나라도 `failed`이면 해당 단계를 실패로 처리함

## E2E `phases.log` 형식

E2E 스크립트는 단계 진행 상태를 `phases.log` 파일로 남깁니다.
아래는 그 파일에 기록되는 이벤트 JSON 형식입니다.

라이프사이클 스크립트는 다음 형식으로 기록합니다.

```json
{"ts":"2026-02-17T04:49:01Z","phase":"infra-up","mode":"no-hosts"}
```

필드:

- `ts`: UTC 타임스탬프
- `phase`: 단계 식별자
- `mode`: 해석 모드(`no-hosts` 또는 `hosts`)

확장 스위트는 다음 형식으로 기록합니다.

```json
{"ts":"2026-02-17T04:49:01Z","phase":"runner-cron","status":"pass"}
```

필드:

- `ts`: UTC 타임스탬프
- `phase`: 케이스 식별자
- `status`: `start|pass|fail`

## 아티팩트 경로

일반 운영자 관점에서는 필수 정보가 아닙니다.  
CI 실패를 직접 디버깅하는 운영자/기여자 관점에서는 유용한 정보입니다.

PR 필수 아티팩트 예시:

- `tmp/e2e/ci-local-no-hosts-<run-id>`
- `tmp/e2e/ci-local-hosts-<run-id>`
- `tmp/e2e/ci-remote-no-hosts-<run-id>`
- `tmp/e2e/ci-remote-hosts-<run-id>`
- `tmp/e2e/ci-rotation-<run-id>`

확장 아티팩트 예시:

- `tmp/e2e/extended-<run-id>` (케이스별 하위 디렉터리 포함:
  `ca-key-recovery/`, `infra-lifecycle/` 등)

## 실패 점검 순서

실패 시 다음 순서로 확인하세요.

1. `phases.log` (어느 단계에서 멈췄는지)
2. `run.log` (상위 실행 흐름)
3. `init.raw.log` / `init.log` (init 단계 상세)
4. `compose-logs.log` 또는 케이스별 로그 (컨테이너 상세)
5. `extended-summary.json` (확장 스위트 케이스 상태)
