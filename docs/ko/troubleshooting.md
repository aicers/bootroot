# 문제 해결

자주 발생하는 장애를 증상별로 정리합니다.
명령/옵션의 전체 정의는 [CLI](cli.md), 실제 실행 흐름은 [CLI 예제](cli-examples.md),
검증 시나리오는 [CI/E2E](e2e-ci.md)를 함께 참고하세요.

## 먼저 확인할 공통 사항

- 실행 바이너리가 맞는지 확인 (`bootroot`, `bootroot-agent`, `bootroot-remote`)
- `bootroot` 실행 시 `--help`로 현재 버전의 옵션을 확인
- OpenBao/step-ca/PostgreSQL/responder 컨테이너(또는 데몬)가 실제로 기동 중인지 확인
- 이름 매핑(`/etc/hosts` 또는 DNS)이 설치 토폴로지와 일치하는지 확인

## "error: unexpected argument"가 발생할 때

가장 흔한 원인은 **다른 바이너리의 옵션을 섞어 쓴 경우**입니다.

- `bootroot` 옵션과 `bootroot-agent` 옵션은 다릅니다.
- `bootroot-remote`도 별도 옵션 집합을 사용합니다.
- 각 바이너리에서 `--help` 출력으로 실제 지원 옵션을 먼저 확인하세요.

## `bootroot infra up`/`bootroot init` 단계가 실패할 때

### 두 번째 설치가 "orphan containers for this project"를 보고할 때

증상:

- 이미 bootroot가 동작 중인 호스트에서 `bootroot infra install`을 실행하면
  Compose가 *첫 번째* 설치본의 컨테이너(대개 OpenBao Agent 사이드카)를
  가리키며 "Found orphan containers ... for this project" 경고를 출력
- 기존 `bootroot-*` 컨테이너가 두 번째 설치에 의해 재생성되고, 첫 번째
  인스턴스의 OpenBao가 sealed 상태로 돌아오거나 비어 있거나 스토리지
  오류를 냄

원인: 두 설치본이 **같은 Compose 프로젝트**로 해석되어, Compose가 첫
인스턴스의 컨테이너와 볼륨을 두 번째 설치본의 것으로 취급합니다. 경로는
두 가지입니다.

- 두 설치본이 하나의 compose 디렉터리를 공유해 같은 `.env`와 같은
  `BOOTROOT_INSTANCE`를 읽는 경우
- 셸에 `COMPOSE_PROJECT_NAME`이 내보내져 있는 경우. 이 값은 기록된
  `BOOTROOT_INSTANCE`와 `--instance-name` 모두보다 우선하므로, 각 `.env`에
  무엇이 적혀 있든 어떤 정체성을 선언했든 두 설치본이 모두 그 하나의
  프로젝트에 놓입니다. 서로 다른 `--instance-name` 값을 준다고 해결되지
  않습니다. 컨테이너 이름만 달라질 뿐 공유하는 프로젝트는 여전히
  하나입니다.

해결:

- 각 설치본에 서로 다른
  `bootroot infra install --instance-name <name>`과 자체 compose
  디렉터리(자체 `.env`, `secrets/`, 생성된 오버라이드)를 주세요.
  [두 번째 인스턴스를 같은 호스트에 배치하기](installation.md#두-번째-인스턴스를-같은-호스트에-배치하기)를
  참고하세요.
- 두 설치본을 다루기 전에 `unset COMPOSE_PROJECT_NAME`을 실행하세요.
- 결과 확인: `docker inspect --format
  '{{index .Config.Labels "com.docker.compose.project"}}' <name>-openbao`가
  해당 인스턴스 이름을 출력해야 하며, 두 설치본의 컨테이너 이름, 볼륨
  이름, 프로젝트 라벨이 겹치지 않아야 합니다.

`-p` 없이 `docker compose down`을 실행해 복구하려 하지 마세요. 디렉터리
이름에서 유추한 프로젝트를 대상으로 삼게 되므로 같은 실수를 반대 방향으로
반복하는 셈입니다.

### OpenBao 관련

공개 루트 연결 오류는
[외부 TLS 실패](#외부-acme-또는-openbao의-tls-핸드셰이크-실패)를 참고하세요.

- OpenBao가 `sealed` 상태인지 확인하고, 필요 시 unseal 후 재시도
- root token/AppRole 자격증명이 유효한지 확인
- KV v2 마운트(`secret` 기본값)가 실제로 존재하는지 확인
- 언실 키와 root token은 역할이 다릅니다.
  - 언실 키: `sealed` 해제
  - root token: 부트스트랩/비상 관리자 작업 권한

### 런타임 인증 누락/인증 실패(`service add`/`rotate`)

증상:

- 인증 입력 누락/불일치(`root token 누락`, `permission denied`,
  AppRole 로그인 실패 등)

확인:

- 현재 인증 경로를 확인:
  - root 경로: `--auth-mode root` + `--root-token`/`OPENBAO_ROOT_TOKEN`
  - AppRole 경로: `--auth-mode approle` + role_id/secret_id(직접 전달 또는 파일)
- AppRole이면 role_id/secret_id 짝이 맞는지, secret_id 만료/폐기 여부 확인
- `permission denied`면 필요한 OpenBao 경로 권한과 현재 정책 범위를 비교
- preview/trust 확인 흐름이면 OpenBao 조회에 필요한 런타임 인증이 전달됐는지 확인

조치:

- 보호된 입력 경로(환경 파일/런타임 시크릿 주입/AppRole 파일)에서
  유효한 런타임 인증을 다시 주입
- AppRole secret_id가 만료됐다면 재발급/회전 후 런타임 입력 갱신
- root token은 부트스트랩/비상 작업 용도로만 제한

### step-ca 초기화/CA 파일 관련

- `secrets/certs/root_ca.crt`
- `secrets/certs/intermediate_ca.crt`

위 파일이 없으면 `bootroot init`이 실패할 수 있습니다.

### PostgreSQL DSN 관련

`dial tcp 127.0.0.1:5432: connect: connection refused`가 보이면
`secrets/config/ca.json`의 `db.dataSource` 호스트가 런타임 기준으로 잘못된 경우가 많습니다.

- `localhost`/`127.0.0.1`/`::1` 입력은 init 과정에서 `postgres`로 정규화되는지 확인
- `db.internal` 같은 원격 호스트는 단일 호스트 가드레일에서 실패(설계된 동작)
- init summary의 DB 호스트 변환 라인(`from -> to`) 확인
- 저장된 DSN은
  `?sslmode=verify-full&sslrootcert=/home/step/certs/root_ca.crt`로 끝나야
  합니다. PostgreSQL은 평문 TCP 연결을 거부합니다. `bootroot init`이
  저장하는 모든 DSN에 둘 다 설정하므로, `sslmode`를 직접 고치지 말고
  `init`을 다시 실행
- `sslmode=disable`인 관리자 DSN(`.env`의 `POSTGRES_SSLMODE` 또는
  `--db-admin-dsn`)은 PostgreSQL이 `pg_hba.conf` 오류로 거부합니다.
  `sslmode`를 빼거나 `verify-full`로 설정

### `docker compose up` 뒤 step-ca가 PostgreSQL에 연결하지 못함

자신만의 `-f` 목록으로 `docker compose up`을 실행한 뒤 step-ca가 TLS
오류(예: 서버가 SSL을 지원하지 않음)나 `pg_hba.conf` 오류로 실패한다면, 그
실행이 PostgreSQL TLS 오버라이드를 빠뜨려 Compose가 PostgreSQL을 TLS 없이
다시 생성한 것입니다. 평문으로 되돌아가는 경로는 없습니다.

- `compose-overrides/docker-compose.postgres-tls.yml`을 적용하는
  `bootroot infra up`을 실행하거나, 그 파일을 `-f` 목록에 추가
- 초기화된 스택 위에서 `bootroot infra install`을 다시 실행한 뒤에도
  같은 상황이 되며, `bootroot infra up`이 복원

### PostgreSQL을 기다리다 `init`이 실패함

`init`은 PostgreSQL을 TLS 설정으로 다시 생성한 뒤 TLS 연결을 최대 60초
기다립니다. 대기가 만료되면 오류에 PostgreSQL과 마지막 연결 오류가
표시되므로 `docker logs <instance>-postgres`를 확인하세요. 키의 소유자나
모드를 직접 바꾸면 PostgreSQL이 시작하지 못합니다. `bootroot rotate
infra-cert`나 `init` 재실행이 이를 다시 적용합니다. 인증서 검증 오류나
인증 오류는 대기를 즉시 끝냅니다.

### compose 오버라이드가 거부됨

`infra up`, `init`, `reinit`, `clean`은 모든 compose 오버라이드를
`docker compose`에 넘기기 전에 검사합니다.
[운영](operations.md#compose-overrides-beside-the-compose-file)을 참고하세요.

- `… 모드 …은(는) 그룹이나 다른 사용자가 쓸 수 있게 합니다`: 오류가 명시한 경로에
  `chmod g-w,o-w`를 실행하세요. compose 디렉터리 자체라면 대개 umask `002`로 만든
  체크아웃입니다.
- `… uid …의 소유이며`: 파일이나 `compose-overrides/`가 root, bootroot를 실행하는
  계정, compose 디렉터리의 소유자 이외의 계정 소유입니다. 내용을 검토한 뒤 지우고,
  그것을 작성하는 명령(호스트의 바인드 옵션을 준 `infra install`, 또는 `init`)을
  다시 실행하세요.
- `… 심볼릭 링크입니다`: 링크를 파일로 바꾸세요.
- `… 없지만, 이전 bootroot 릴리스의 …이(가) 있습니다`: 오버라이드가 `0.7.0`까지의
  릴리스가 쓰던 `secrets/` 아래 위치에만 있습니다. 오류의 안내대로 다시 만드세요.
- `bootroot clean`은 거부된 오버라이드에서 멈추지 않습니다. 그 파일을
  `docker compose down`에서 빼고 경고한 뒤 `compose-overrides/`를 제거합니다.

### responder 체크 관련

- step-ca에서 responder의 `:80`에 접근 가능한지 확인
- responder 관리자 API(`:8080`) 경로가 올바른지 확인

`init`의 responder 점검은 실패 원인을 구분해서 보고하며, 각각 확인할
곳이 다릅니다.

- *"N초 동안 ... 연결하지 못했습니다"* — responder가 아예 응답하지 않은
  경우입니다. 아직 기동 중이거나, 실행되지 않았거나, 관리자 포트가
  게시되지 않은 상태입니다. 메시지에는 마지막 전송 오류가 함께 표시됩니다.
  `https://` responder에서는 TLS 신뢰/핀 검증 실패도 연결 실패로 나타나므로,
  기동이 느린 것이라고 단정하기 전에 이 원인을 먼저 확인하세요. 기본값
  60초보다 오래 걸리는 것뿐이라면 `--responder-ready-timeout-secs`를
  늘리세요. 이때 `--responder-timeout-secs`를 늘려도 소용이 없습니다.
  거부된 연결은 요청 타임아웃을 기다리지 않고 즉시 실패하기 때문입니다.
- *"... `<상태 코드>`을(를) 반환했습니다"* — responder에는 연결되었지만
  요청이 거부된 경우이므로 더 기다려도 해결되지 않습니다. `--responder-url`
  과 HMAC 비밀값을 확인하세요. `401`은 서명 불일치입니다.
  `HMAC secret is not configured`가 붙은 `503`은 해당 URL의 responder가
  아직 플레이스홀더 시크릿으로 동작하고 있다는 뜻입니다.
- *"Failed to build the HTTP-01 registration request"* — 요청 자체가 만들어
  지지 않아 전송되지 않은 경우이므로 대기도 일어나지 않습니다. 메시지에
  표시된 엔드포인트가 `--responder-url`로부터 만들어진 값이며, 보통
  `http://` 접두사가 빠진 것이 원인입니다. 이 경우에는 어느 타임아웃을
  늘려도 달라지지 않습니다.

## `bootroot service add` 결과가 기대와 다를 때

### preview 모드와 기본 실행 모드를 구분

- `--print-only`/`--dry-run`은 preview 모드입니다.
- preview 모드는 파일/상태를 실제로 쓰지 않습니다.
- trust 프리뷰까지 보려면 preview에서도 런타임 인증이 필요할 수 있습니다.

### 전달 모드(`--delivery-mode`)를 확인

- `local-file`: step-ca/OpenBao/responder가 동작하는 같은 머신에 서비스 추가
- `remote-bootstrap`: 서비스가 다른 머신에 추가되며 `bootroot-remote` 방식으로 반영

모드와 실제 배치가 맞지 않으면 설정 반영 경로가 어긋납니다.

이미 등록된 서비스의 전달 모드를 변경하려면 서비스를 제거한 뒤 새 모드로 다시
추가하세요. `service add`는 기존 항목의 전달 모드 전환을 거부합니다:

```bash
bootroot service remove --registration-id <name> --yes
bootroot service add \
  --registration-id <name> \
  --service-name <name> --delivery-mode remote-bootstrap ...
```

전체 정리 동작과 `--delete-artifacts` 플래그는
[CLI → bootroot service remove](cli.md#bootroot-service-remove)를 참고하세요.

## `remote-bootstrap`이 실패할 때

- 서비스 머신에서 `bootroot-remote bootstrap`이 성공적으로 완료되었는지 확인
- 실행 중인 `bootroot-agent`는 fast-poll 루프로 trust와 secret_id 회전을 스스로
  반영하므로, 회전마다 운영자가 조치할 필요는 없습니다
- `bootroot-remote apply-secret-id`는 호스트의 `secret_id`가 아직 유효할 때만
  동작합니다. 이미 만료되었다면 [운영 → `secret_id`가 만료된 원격 호스트
  복구](operations.md#recovering-a-remote-host-whose-secret_id-expired)를 참고
- bootstrap summary JSON에서 모든 항목이 `applied` 상태인지 확인

### Wrap token 만료

`bootroot-remote bootstrap --artifact` 실행 시 wrap-token-expired 오류가
발생하면, `wrap_token` TTL(기본값 30분)이 명령 실행 전에 경과한 것입니다.

복구:

1. control node에서 동일한 인자로 `bootroot service add`를 다시 실행합니다.
   멱등 재실행으로 새 `wrap_token`을 발급합니다.
2. 갱신된 `bootstrap.json`을 원격 호스트로 전송합니다.
3. `bootroot-remote bootstrap --artifact <경로>`를 다시 실행합니다.

### Wrap token 이미 언래핑됨

`bootroot-remote bootstrap --artifact` 실행 시 토큰이 이미 언래핑되었다고
보고되면, 정당한 호출 전에 제3자가 `wrap_token`을 소비한 것입니다.
잠재적 보안 사고로 표시됩니다.

복구:

1. 누가 또는 무엇이 토큰을 소비했는지 조사합니다.
2. `secret_id`를 회전합니다:
   `bootroot rotate approle-secret-id --registration-id <service>`.
3. `bootroot service add`를 다시 실행해 새 `wrap_token`을 생성합니다.
4. 아티팩트를 전송하고 원격 호스트에서 `bootroot-remote bootstrap`을
   실행합니다.

### service add 재실행 시 정책만 불일치

기존 서비스에 `bootroot service add`를 다시 실행했을 때 정책 불일치 오류가
발생하면, 비정책 인자는 일치하지만 정책 플래그(`--secret-id-ttl`,
`--secret-id-wrap-ttl`, `--no-wrap`)가 저장된 값과 다른 경우입니다.
`bootroot service update`를 사용해 정책 필드를 별도로 변경하세요.

## 인증서 발급/갱신이 실패할 때

### HTTP-01 실패

- `urn:ietf:params:acme:error:connection`("The server could not connect to
  validation target")은 이제 step-ca가 리스폰더에 도달하지 못했거나,
  step-ca 컨테이너가
  [리스폰더를 통한 검증](installation.md#리스폰더를-통한-검증)에서 설명한
  프록시 변수보다 먼저 만들어졌다는 뜻입니다.
  `docker exec <instance>-ca env`에서 대소문자와 무관하게 `proxy`가
  들어간 변수를 확인하고(정확히 `HTTP_PROXY=http://bootroot-http01:80`
  하나만 있어야 합니다), 리스폰더가 실행 중인지 확인한 뒤
  `bootroot infra up`을 실행하세요.
- `bootroot service add`는 서비스 FQDN을 `bootroot-http01` 컨테이너에
  Docker 네트워크 별칭으로 자동 등록합니다. 컨테이너 재시작 후 별칭이
  사라진 경우 `bootroot infra up`을 실행하면 `state.json`에서 별칭을
  자동 재적용합니다.
- 먼저 해당 추가 명령의 요약을 확인하세요. `- 등록된 HTTP-01 DNS 별칭:`
  줄이 등록된 별칭 개수를 알려주며, `0개 (등록을 건너뛰었습니다; 위 경고를
  확인하세요)`는 등록된 별칭이 없다는 뜻이며, 구체적인 원인은 그 위에 출력된
  경고에 나옵니다. 추가 자체는 성공했으므로 원인을 해결한 뒤
  `bootroot infra up`으로 별칭을 등록하면 됩니다.
- 제공되는 compose 파일로 실행하지 않는 step-ca(번들된 리스폰더가 없는
  운영자 자신의 compose 파일, 또는 호스트 설치)는 서비스 FQDN을 responder
  IP로 찾을 수 있어야 합니다.
- 서비스 머신(원격 추가 시)도 step-ca/responder 이름을 올바른 IP로 찾을 수 있어야 합니다.

### `infra up` 이후 모든 발급이 `Invalid signature`로 실패(이전 빌드)

단일 머신 배포에서 `bootroot infra up`을 실행한 시점부터 모든 발급과
갱신이 `Responder returned 401 Unauthorized: Invalid signature`로
실패한다면, 리스폰더가 렌더링된 설정 없이 다시 생성된 것입니다. bootroot
`0.3.0` 이하 버전은 HTTP-01 admin 바인딩이 루프백(기본값)인 모든
배포에서 이렇게 동작했습니다. `init` 이후 첫 `infra up`이 리스폰더를
번들의 `responder.toml.compose`와 그 플레이스홀더 `hmac_secret`으로
되돌렸고, 에이전트는 계속 배포의 실제 HMAC으로 서명했습니다.

확인하려면 `docker inspect <instance>-http01`을 실행하세요. 이 상태의
리스폰더는 명령이 `--config=/app/responder.toml`로 나타나며, 정상
리스폰더는 `--config=/app/responder/responder.toml`과 `/app/responder`
마운트를 보여 줍니다.

이 상태에 있는 동안 리스폰더는 admin 포트에 접근할 수 있는 모든
대상으로부터 번들의 플레이스홀더 시크릿으로 서명된 등록도
수락했습니다.

수정이 포함된 버전으로 `bootroot infra up`을 한 번 실행하세요.
렌더링된 설정이 마운트된 상태로 리스폰더가 다시 생성되며, 그 밖에
복구할 것은 없습니다. 에이전트는 다음 시도에서 성공합니다
(`bootroot rotate force-reissue`로 즉시 시도하게 할 수 있습니다).

### 모든 발급이 `503`과 `HMAC secret is not configured`로 실패

`Responder returned 503 Service Unavailable: HMAC secret is not configured`
는 리스폰더가 플레이스홀더 `hmac_secret`으로 동작하고 있다는 뜻입니다.
`docker logs <instance>-http01`에는 이에 대응하는,
`hmac_secret is the bundled placeholder`로 시작하는 오류 줄이 나타납니다.

이는 바로 앞 절에서 설명한 것과 같은 컨테이너 상태입니다
(`docker inspect <instance>-http01`의 명령이
`--config=/app/responder.toml`로 나타남). 이 버전의 리스폰더는 이
상태에서 `503`으로 응답하며, 이전 버전은
`401 Unauthorized: Invalid signature`로 응답하면서 플레이스홀더를
수락했습니다. 이 상태에서는 어떤 시크릿으로도 등록이 수락되지 않으며,
컨테이너가 다시 생성되기 전에 등록된 토큰은 컨테이너와 함께 사라집니다.

- 초기화된 배포에서는 `state.json`이 있는 디렉터리에서
  `bootroot infra up`을 실행하세요.
- 배포가 한 번도 초기화되지 않았거나, 변경된 바인딩을 기록하려고
  `infra install`을 다시 실행했거나,
  `compose-overrides/docker-compose.responder.override.yml`이 없다면
  대신 `bootroot init`을 실행하세요.
- 수동으로 배포한 리스폰더는 `responder.toml`에 실제 `hmac_secret`이
  있어야 합니다.

에이전트는 다음 시도에서 성공합니다.

### `Finalize failed: badCSR`

- 요청 SAN이 step-ca 프로비저너 정책과 맞지 않을 때 발생합니다.
- 서비스 SAN 생성 규칙과 CA 정책을 함께 점검하세요.

### CLI HMAC이 첫 시도에서만 작동하고 재시도 시 실패(이전 빌드)

첫 발급 시도는 성공하지만 재시도에서
`401 Unauthorized: Invalid signature`로 실패하고,
`--http-responder-hmac`(또는 기타 CLI 오버라이드)을 `agent.toml` 없이
명령행으로만 전달한 경우, #475 수정이 포함된 빌드로 업그레이드하세요.
이전 빌드에서는 데몬이 설정 파일을 다시 읽을 때 CLI 값을 재적용하지 않아
재시도 시 CLI 오버라이드가 사라졌습니다. 이전 빌드의 임시 해결 방법은
`agent.toml`의 `[acme]` 섹션에 `http_responder_hmac`을 직접 추가하는
것입니다.

### ACME 디렉터리 재시도 반복

핸드셰이크, 인증서, TCP 메시지는
[외부 TLS 실패](#외부-acme-또는-openbao의-tls-핸드셰이크-실패)를 참고하세요.

- `server` URL이 `https://`인지 확인 (`http://` 거부)
- 시스템 trust 또는 `trust.ca_bundle_path`가 올바른지 확인
- 검증은 끌 수 없습니다. trust 앵커, 인증서 SAN, 시계를 바로잡습니다.
  에이전트에 설정한 앵커가 ACME 서버 인증서를 서명한 앵커와 같은지
  확인하세요:
  `openssl s_client -connect <host>:<port> -showcerts </dev/null`

### `rotate infra-cert`가 `permission denied`로 실패 (이전 빌드)

`bootroot rotate infra-cert`가 `bootroot-http01`은 갱신한 뒤
`openbao`에서 `open /output/server.key: permission denied`로 실패한다면,
`init` 실행 이후 배포의 `secrets/` 디렉터리 소유자가 바뀐 것입니다.
OpenBao TLS 인증서는 `secrets/`의 소유자로 실행되는 `step` 컨테이너가
기록하지만, 출력 디렉터리 `<compose-dir>/openbao/tls`는 `secrets/`의
*형제* 경로이므로 secrets 트리와 함께 옮겨가지 않고 `init`이 실행되던
uid를 그대로 유지합니다.

이슈 #739 수정이 포함된 빌드로 업그레이드하십시오. 이제 모든 발급은 인증서를
기록하기 전에 `<compose-dir>/openbao/tls`를 확인된 `secrets/` 소유자로
chown합니다. 이전 빌드에서는 디렉터리를 직접 다시 소유시킨 뒤 회전을
재실행하십시오.

```bash
sudo chown -R -h "$(stat -c '%u:%g' /path/to/secrets)" \
  /path/to/compose-dir/openbao/tls
bootroot rotate infra-cert --yes
```

수정이 포함된 빌드에서는 발급이 `Refusing to use a symlink as the
OpenBao TLS output directory`로 중단될 수 있습니다. 이는
`<compose-dir>/openbao/tls`가 실제 디렉터리가 아니라 심볼릭 링크라는
뜻입니다. bootroot는 이 경로를 링크로 만들지 않으며, 마운트 원본
경로가 최종 구성요소까지 해석되어 root chown과 인증서 기록이 모두 링크
대상 안에서 일어나게 되므로 이를 거부합니다. 링크를 실제 디렉터리로
교체한 뒤(대상에 현재 사용 중인 `server.{crt,key}`가 있다면 함께
옮깁니다) 다시 실행하십시오. `openbao/tls`보다 *상위* 경로의 심볼릭
링크는 문제가 없으며 기존과 동일하게 해석됩니다.

### bootroot 내부 자격 증명의 인증서 만료

registrar 엔드포인트를 제공하는 호스트에서 엔드포인트 데몬이, 또는 데몬이
응답하는 `mint`나 `deregister`가 다음 오류로 실패합니다(실제로는 한 줄이며
여기서는 줄을 나눴습니다).

```text
the bootroot-internal credential's certificate expired at <RFC 3339 time>;
run `bootroot rotate registrar-internal-credential`
```

데몬이 OpenBao에 인증할 때 쓰는 클라이언트 인증서가 `notAfter`를 지난
것입니다. 이 인증서를 무인으로 갱신하는 주체는 없으므로, bootroot는 어떤
요청도 보내기 전에 이를 거부합니다.

- 실행 중인 데몬은 모든 `mint`와 `deregister`에 이 오류로 응답하고,
  엔드포인트의 인증서 두 개도 더 이상 갱신하지 못합니다.
- 재시작한 데몬은 기동하지 못합니다.
- 이미 등록된 서비스는 계속 동작합니다. 서비스의 에이전트는 자신의
  AppRole로 인증하고 registrar 없이 ACME로 갱신하기 때문입니다.

컨트롤 노드에서 root로, OpenBao 루트 토큰을 사용해 자격 증명을 교체하십시오.

```bash
bootroot rotate registrar-internal-credential
```

이 명령은 유효 기간 10년의 새 리프를 오프라인으로 서명하고
(`rotate infra-cert`와 마찬가지로 Docker, 중간 CA 키, `password.txt`가
필요합니다) OpenBao의 `auth/cert` 항목을 그 리프에 고정한 뒤 데몬을
재로드합니다.
데몬이 멈춰 있었다면 다시 시작하십시오. 이 자격 증명을 ACME로 발급하던
빌드에서 업그레이드한 스택에서는 디스크의 리프가 업그레이드 후 인증서 수명
한 번(기본 24시간) 안에 만료되며, 같은 명령으로 마이그레이션합니다.
[bootroot 내부 자격 증명](operations.md#bootroot-내부-자격-증명)을
참고하십시오.

### 발급 직후 호환성 자동 강화 실패

## 외부 ACME 또는 OpenBao의 TLS 핸드셰이크 실패

공개 루트 ACME와 OpenBao 연결은 기본적으로 TLS 1.3의 X25519MLKEM768만
제시합니다. 기존 외부 서버나 TLS 검사 릴레이가 이 프로필을 거부하면 운영자가
고전 키 교환을 허용할 때까지 실패합니다. 자동 fallback은 없으며 인증서 검증은
항상 유지됩니다.

오류 출력은 다음 세 원인을 구분합니다. 괄호 안에는 전송 계층의 상세 원인이 나옵니다.

- `<host>와(과)의 TLS 핸드셰이크 실패`: 서버가 TLS 1.3과 양자내성 키 교환
  X25519MLKEM768을 받지 않을 수 있습니다. `trust.ca_bundle_path`가 없는
  ACME 연결은 `agent.toml`의 `[trust]` 아래에
  `allow_classical_key_exchange = true`를 설정하고 다시 읽어 들이세요.
  로컬 CA 번들이 없는 OpenBao는 `--openbao-allow-classical-key-exchange`를
  지정하세요. `bootroot init`은 이후 명령에서 사용하도록
  `state.json`의 `openbao_allow_classical_key_exchange`에 기록합니다.
  플래그 없이 `init`을 다시 실행하면 기록된 값을 해제합니다.
  이미 고전 키 교환을 허용한 연결의 오류에는 opt-in 안내가 붙지 않습니다.
- `<host>의 인증서 검증 실패`: trust 앵커, SAN, 시계를 바로잡으세요.
  두 설정 모두 인증서 검증을 완화하지 않습니다.
- `<host>에 연결할 수 없습니다`: DNS, 서버 리스너, 네트워크 경로를 확인하세요.

원인이 확인된 핸드셰이크 실패는 디렉터리 조회, 발급, OpenBao 기동 대기에서
재시도 없이 즉시 반환합니다. 인증서 및 TCP 오류와 원인 불명 연결 오류는 기존
재시도 정책을 유지하며, 데몬의 다음 예약 갱신 확인도 그대로 실행됩니다.
에이전트는 발급 실패 로그에 분류된 메시지를 남깁니다. `--oneshot`은 stderr에도
출력하고 1로 종료합니다(`--log-file`을 주면 stderr 대신 로그 파일에 별도의
ERROR 이벤트로 기록합니다). CLI 명령은 선택한 언어로 오류를 출력하고 1로 종료합니다.

`status`는 OpenBao 상태 확인에서 분류된 오류가 발생해도 종합 요약을 먼저
출력합니다. `service remove`는 시도한 리소스의 결과를 먼저 출력합니다.
분류된 오류가 있으면 다시 실행할 수 있도록 상태 항목을 유지하고 로컬 산출물
삭제와 프로필 제거를 건너뜁니다. AppRole 일괄 순환은 원인이 확인된 핸드셰이크
오류를 반환하기 전에 이미 순환한 대상을 포함하여 수집한 대상별 결과를
출력하며, 남은 대상에는 요청하지 않습니다.

배포 번들이나 핀이 있으면 항상 기본 프로필을 사용하므로 opt-in은 효과가 없습니다.
OpenBao가 로컬 번들과 공개 루트를 함께 신뢰하는 연결도 같습니다. HTTP는 평문입니다.

## OpenBao, HTTP-01 관리자 API 또는 registrar 엔드포인트가 클라이언트를 거부하는 경우

OpenBao의 TLS 리스너, TLS를 제공할 때의 HTTP-01 리스폰더 관리자 API 및
registrar 엔드포인트는 하이브리드 포스트 양자 키 교환 X25519MLKEM768을 사용하는 TLS 1.3만 받습니다. 이 그룹을
제시하지 않거나 TLS 1.2만 제시하는 클라이언트는 핸드셰이크에서 거부됩니다.

리스폰더는 거부할 때마다 컨테이너 로그에 WARN으로 남기며, 클라이언트 주소는
`peer`에 있습니다.

<!-- markdownlint-disable MD013 -->
```text
HTTP-01 admin API refused a TLS handshake: peer is incompatible: NoKxGroupsInCommon peer=<client address>
```
<!-- markdownlint-enable MD013 -->

OpenBao는 자체 컨테이너 로그에 INFO로 남기며, bootroot의 문구가 아니라 Go의
다음 줄로 나타납니다.

```text
http: TLS handshake error from <client address>: ...
```

registrar 엔드포인트는 핸드셰이크 거부를 에이전트 로그에 WARN으로 남깁니다.
같은 줄에 연결 id, 피어 uid와 pid가 포함됩니다.

<!-- markdownlint-disable MD013 -->
```text
Registrar endpoint could not complete a TLS handshake: peer is incompatible: NoKxGroupsInCommon connection=<id> peer_uid=<uid> peer_pid=<pid> reason=handshake-failed
```
<!-- markdownlint-enable MD013 -->

step-ca도 TLS 1.3만 받으므로 TLS 1.2만 제시하는 ACME 클라이언트는 거부됩니다.
step-ca에는 키 교환 그룹 설정이 없어 TLS 1.3의 classical X25519는 계속 받습니다.
bootroot 자체 클라이언트는 step-ca에 X25519MLKEM768만 제시하므로 이 그룹으로
연결합니다.

배포의 CA 번들이나 핀을 신뢰하는 모든 bootroot 클라이언트는 TLS 1.3에서
X25519MLKEM768만 제시합니다. `with_local_trust`가 로컬 번들을 찾은 경우에는
공개 CA가 서명한 OpenBao도 이 프로필을 지원해야 합니다. 사용자 지정 번들로
신뢰하는 TLS 프록시에도 같은 조건이 적용됩니다. 공개 루트만 신뢰하는 외부
클라이언트도 이 프로필을 기본으로 사용합니다. 공개 루트 ACME는 `[trust]`의
`allow_classical_key_exchange = true`, 로컬 번들이 없는 OpenBao는
`--openbao-allow-classical-key-exchange` 또는 기록된
`openbao_allow_classical_key_exchange`로 연결별 라이브러리 기본값을
허용할 수 있습니다. 평문 HTTP는 바뀌지 않습니다.
[외부 TLS 실패](#외부-acme-또는-openbao의-tls-핸드셰이크-실패)를 참고하세요.

해결 방법은 이 그룹을 제시하는 클라이언트를 쓰는 것입니다. 이번 릴리스의
bootroot 바이너리, OpenSSL 3.5 이상이나 Go 1.24 이상으로 만든 도구가 해당합니다.
호스트의 OpenSSL이 OpenBao 또는 HTTP-01 관리자 API에 접속할 수 있는지
확인하려면 다음을 실행하세요.

```bash
openssl s_client -connect <host>:<port> -tls1_3 -groups X25519MLKEM768
```

## 회전 후 FD 비동기 문제 (이슈 #614)

`bootroot rotate ca-key` 또는 `bootroot rotate force-reissue` 이후,
모든 상태 점검, 로그, `openssl x509 -subject -issuer -noout` 비교가
정상으로 보임에도 mTLS 핸드셰이크가 `UNABLE_TO_GET_ISSUER_CERT`로
실패합니다. 이는 신뢰 번들이 **새** PKI 세대로 갱신되었음에도 컨슈머
프로세스가 열린 파일 디스크립터를 통해 **이전** leaf 인증서를 계속
서빙하고 있다는 의미이며, 두 중간 CA가 동일한 `Subject DN` /
`Issuer DN`을 공유하기 때문에 DN 검사만으로는 구별할 수 없습니다.

배경: [운영 → 회전과 in-FD 함정](operations.md#회전과-in-fd-함정) 참조.

### 진단: leaf의 AKI와 신뢰된 중간 CA의 SKI 비교

식별자는 leaf의 Authority Key Identifier(AKI)와 신뢰 번들 내 중간
CA의 Subject Key Identifier(SKI)입니다. 일치하지 않으면 체인이
끊어진 것입니다.

```bash
# 컨슈머가 실제로 서빙 중인 leaf 검사 (라이브 FD):
openssl s_client -connect <consumer-host>:<port> -showcerts \
    </dev/null 2>/dev/null \
  | openssl x509 -text -noout \
  | grep -E "Subject:|Issuer:|Authority Key Identifier" -A1

# 컨슈머의 현재 신뢰 번들 내 중간 CA 검사:
openssl x509 -in <ca-bundle-or-intermediate>.pem -text -noout \
  | grep -E "Subject:|Subject Key Identifier" -A1
```

leaf의 `Authority Key Identifier`는 중간 CA의 `Subject Key
Identifier`와 같아야 합니다. DN만 일치하고 키 ID가 다르면 컨슈머가
오래된 FD에 갇혀 있는 것입니다.

### 복구

1. 컨슈머 프로세스를 리로드하거나 재시작하여 디스크에서 인증서/키를
   다시 읽도록 합니다. 정확한 조치는 배포 스타일에 따라 다릅니다.
   - systemd 유닛: `systemctl reload <unit>` (프로세스가 `SIGHUP`으로
     재읽지 않으면 `restart` 사용).
   - 네이티브 데몬: `pkill -HUP <process-name>`.
   - 컨테이너: `docker restart <container-name>`.
2. 위 진단으로 재검증합니다. leaf의 AKI가 새 중간 CA의 SKI와
   같아져야 합니다.
3. 다음 회전이 조용히 깨지지 않도록 갱신 후 훅을 구성합니다.
   서비스가 `--reload-style` 없이 등록된 경우 제거 후 재등록 없이
   `bootroot service update`로 그 자리에서 훅을 재구성할 수 있습니다.

   ```bash
   bootroot service update --registration-id <name> \
     --reload-style sighup --reload-target <process-name>
   ```

   systemd / sighup / docker-restart 레시피는
   [운영 → 등록 시점에 갱신 후 훅을 구성하기](operations.md#등록-시점에-갱신-후-훅을-구성하기)를
   참조하세요.

## 파일/훅 관련 오류

- `profiles.paths`의 상위 디렉터리 존재 여부와 쓰기 권한 확인
- 실행 계정 권한 확인
- 훅 실패 시 `command` 경로/권한, `working_dir` 존재 여부 확인
- 로그의 출력 잘림(트렁케이션) 경고 메시지 확인

## 로컬 E2E 실행에서만 주로 발생하는 이슈

- `hosts` 모드는 호스트 `/etc/hosts` 수정이 필요해 `sudo -n` 권한이 필요합니다.
- 로컬에서 `sudo -n`이 불가능하면 `--skip-hosts` 경로를 사용하세요.
- 이는 로컬 제약 우회이며, CI는 `hosts` 모드도 검증합니다.
