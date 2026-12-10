# CLI

이 문서는 Bootroot 자동화를 위한 CLI(`bootroot`, `bootroot-remote`) 사용 방법을 정리합니다.

## 개요

CLI는 infra 기동/초기화/상태 점검과 서비스 온보딩, 발급 검증,
시크릿 회전을 제공합니다.
또한 Prometheus/Grafana 기반 로컬 모니터링을 관리합니다.
역할:

- `bootroot`: step-ca가 동작하는 머신에서 infra/init/service/rotate/monitoring 자동화
- `bootroot-remote`: 원격 서비스가 동작하는 머신에서 일회성 bootstrap 수행
  (`apply-secret-id` 하위 명령은 호스트의 `secret_id`가 아직 유효할 때만
  동작합니다. [`secret_id`가 만료된 원격 호스트
  복구](operations.md#recovering-a-remote-host-whose-secret_id-expired) 참고)

주요 명령:

- `bootroot infra install`
- `bootroot infra up`
- `bootroot init`
- `bootroot status`
- `bootroot service add`
- `bootroot service update`
- `bootroot service remove`
- `bootroot service info`
- `bootroot verify`
- `bootroot rotate`
- `bootroot clean`
- `bootroot openbao save-unseal-keys`
- `bootroot openbao delete-unseal-keys`
- `bootroot registrar capabilities`
- `bootroot registrar issue`
- `bootroot monitoring`
- `bootroot-remote bootstrap`
- `bootroot-remote apply-secret-id`

## 공통 옵션

- `--lang`: 출력 언어 (`en` 또는 `ko`, 기본값 `en`)
  - 환경 변수: `BOOTROOT_LANG`

표기 규칙: 옵션 설명에 `(환경 변수: ...)`가 있으면 해당 옵션이 환경 변수 입력을
지원한다는 뜻입니다. 옵션 설명에 `(기본값 ...)`가 있으면 코드에 기본값이
정의되어 있다는 뜻입니다. 위 표기가 없으면 해당 항목은 기본값이 없거나
(필수/선택 입력) 환경 변수 입력을 지원하지 않습니다.

## bootroot CLI 자동 준비 범위와 운영자 책임

bootroot CLI가 자동으로 설치/기동해 주는 항목(Docker 방식):

- `bootroot infra up` 기준 OpenBao/PostgreSQL/step-ca/HTTP-01 responder
  컨테이너의 이미지 pull, 생성, 기동 및 `state.json`에 등록된 HTTP-01
  DNS 별칭 재적용
  (서비스 이미지 build가 필요한 경우 별도 `docker compose build` 수행 필요)
- `bootroot service add` 기준 서비스의 HTTP-01 검증 FQDN을
  `bootroot-http01` 컨테이너에 Docker 네트워크 별칭으로 자동 등록
- 기본 토폴로지(OpenBao/PostgreSQL/step-ca/HTTP-01 responder를 한 머신에 배치)에서는
  `bootroot init`이 step-ca/responder용 OpenBao Agent 설정을 생성하고,
  compose override로 전용 OpenBao Agent 컨테이너(`openbao-agent-stepca`,
  `openbao-agent-responder`)를 활성화

bootroot CLI가 자동으로 준비하는 항목:

- 서비스/시크릿 관련 설정 및 상태 파일(`state.json`, 서비스별 AppRole/secret 파일 등)
- `service add`/`init`/`rotate` 흐름에서 생성되는 로컬 구성 파일 갱신

운영자가 직접 설치/관리해야 하는 항목:

- `bootroot` CLI
- `bootroot-agent`
- `bootroot-remote`(추가 서비스가 step-ca 운영 머신이 아닌 다른 머신에서 동작할 때,
  해당 서비스 머신에서 실행하는 CLI)

프로세스 상시 운영도 운영자 책임입니다: `bootroot-agent`는 호스트 데몬
(예: `Restart=always` 또는 `on-failure`가 설정된 systemd 유닛)으로
실행합니다. 컨테이너로 동작하는 소비 애플리케이션에는 컨테이너 restart
정책과 Docker 데몬 부팅 자동 시작을 함께 적용하세요.

두 전달 모드 모두에서 실행 중인 `bootroot-agent`는 fast-poll 루프로 스스로
최신 상태를 유지합니다. OpenBao에서 trust, `secret_id`, 리스폰더 HMAC,
EAB 회전을 가져와 `agent.toml`을 재렌더하므로 어느 서비스 호스트에도 두
번째 데몬(서비스별 OpenBao Agent)이 필요 없습니다. 추가 서비스가 step-ca
운영 머신이 아닌 다른 머신에서 동작하는 경우, 해당 서비스 머신에서
`bootroot-remote bootstrap`을 1회 실행해 초기 설정 번들을 반영하고
`bootroot-agent`를 기동합니다. `bootroot-remote apply-secret-id`는
호스트의 `secret_id`가 아직 유효할 때만 동작합니다. 이미 만료되었다면
[`secret_id`가 만료된 원격 호스트
복구](operations.md#recovering-a-remote-host-whose-secret_id-expired)를 참고하세요.

## 이름 해석(DNS/hosts) 운영 책임

핵심 원칙:

- compose 스택에서는 HTTP-01 검증을 위해 step-ca가 서비스 검증 FQDN을
  해석할 필요가 없습니다. step-ca가 모든 검증을 리스폰더를 통해 가져오기
  때문입니다. `bootroot service add`는 여전히 `bootroot-http01` 컨테이너에
  별칭을 등록합니다.
  [리스폰더를 통한 검증](installation.md#리스폰더를-통한-검증)을
  참고하세요.
- step-ca/responder를 IP가 아닌 이름으로 접근하면, 관련 호스트들에서
  DNS/hosts 매핑을 일관되게 맞춰야 합니다.

상세 기준과 조건별 설명은 개요의 [/etc/hosts 매핑 설정](index.md#etchosts-매핑-설정)을
참고하세요.

## bootroot의 파일 기록 방식

bootroot가 만드는 파일은 모두 스테이징 후 이름 변경(stage-then-rename) 방식으로
게시됩니다. 먼저 대상 파일과 같은 디렉터리에 임시 파일로 바이트를 쓰고, 그 임시
이름 상태에서 최종 권한·소유권을 설정하고 flush까지 마친 뒤에야 대상 경로로
rename합니다. 운영 중인 스택 주변에서 알아 두면 좋은 결과는 일곱 가지입니다.

- **읽는 쪽이 잘린 파일을 보지 않습니다.** 파일을 마운트한 컨테이너, 템플릿을
  다시 렌더링하는 사이드카, `.env`를 해석하는 `docker compose`, `agent.toml`을
  다시 읽는 `bootroot-agent` 모두 이전 파일 아니면 완전한 새 파일만 봅니다. 도중에
  실패한 쓰기는 이전 파일을 그대로 두고 임시 파일을 제거합니다.
- **최종 권한이 파일이 나타나는 순간부터 적용됩니다.** 갓 기록된 CA 비밀번호,
  복구 키, OpenBao 언실 키, `secret_id`, 리스폰더 HMAC이 의도보다 넓은 권한으로
  노출되는 구간이 없습니다.
- **rename은 새 inode를 설치합니다.** 매 쓰기마다 대상 경로의 inode가 바뀌므로,
  파일 디스크립터를 열어 둔 쪽(`tail -f`, 기동 시 파일을 연 컨테이너)은 경로를
  다시 열기 전까지 이전 내용을 계속 읽습니다. *디렉터리* 바인드 마운트는 rename을
  따라가지만 단일 *파일* 바인드 마운트는 따라가지 않으므로, 새 버전을 반영하려면
  컨테이너를 재시작해야 합니다.
- **하드 링크는 끊어집니다.** 잘라 쓰기(truncate)는 같은 inode를 가리키는 모든
  하드 링크에 새 내용을 그대로 전달했습니다. rename은 주어진 이름 하나에만 새
  inode를 설치하므로, 나머지 링크는 이전 내용을 그대로 들고 그 쓰기 시점부터
  파일을 따라가지 않습니다. bootroot가 기록하는 경로에서 하드 링크는 지원하지
  않습니다. bootroot가 쓴 파일이 다른 위치에도 있어야 한다면, bootroot가 링크를
  따라 기록하는 경로(아래 참고)에 심볼릭 링크를 두거나, 파일을 만드는 명령을
  실행한 뒤 직접 복사하십시오.
- **ACL, 확장 속성(xattr), SELinux 레이블은 쓰기를 넘어 유지되지 않습니다.**
  이들은 rename이 교체하는 inode에 붙어 있었고, 스테이징한 임시 파일은 아무것도
  붙어 있지 않은 상태로 새로 만들어집니다. 넘어오는 것은 아래에 설명한 규칙에
  따른 권한 비트뿐입니다. `state.json`이나 `.env`에 걸어 둔 POSIX ACL은 다음
  쓰기 이후 아무 안내 없이 사라지고, SELinux 호스트에서는 새 inode가 직접 지정한
  파일 레이블 대신 상위 디렉터리의 기본 레이블을 받습니다. 파일을 다시 쓰는
  명령을 실행할 때마다 다시 적용하거나, 새로 만들어지는 파일이 상속하도록 상위
  디렉터리에 설정해 두십시오.
- **쓰기를 막는 권한이 파일에서 디렉터리로 옮겨 갔습니다.** 잘라 쓰기는
  *파일*에 대한 쓰기 권한이 필요했지만, rename은 파일을 담은 *디렉터리*에 대한
  쓰기 권한이 필요하고 파일 자체에는 아무 권한도 필요하지 않습니다. 그래서 두
  가지 구성에서 동작이 바뀝니다. 읽기 전용 디렉터리 안의 쓰기 가능한 파일은
  전에는 갱신됐지만 이제 임시 파일을 만드는 단계에서 실패합니다. 그리고
  bootroot가 기록하는 경로에 쓰기 잠금 용도로 걸어 둔 `chmod 444`는 이제 아무것도
  막지 못합니다. 쓰기가 파일을 열어서가 아니라 파일을 교체해서 성공하기
  때문입니다. bootroot로부터 경로를 지키려면 상위 디렉터리의 쓰기 권한을
  회수하거나 `chattr +i`로 파일을 불변으로 만드십시오. rename이 여전히 존중하는
  경계는 이 둘입니다.
- **크래시는 잘린 대상 파일이 아니라 `.tmpXXXXXX` 형제 파일을 남깁니다.** 임시
  파일을 만든 뒤 rename하기 전에 장비가 죽으면 대상 경로에는 이전 파일이 그대로
  남고 — 이것이 이 방식의 목적입니다 — 같은 디렉터리에 낯선 `.tmpXXXXXX` 파일이
  함께 남습니다. 이 파일은 쓰기가 도달했던 모드를 그대로 달고 있습니다.
  스테이징 파일이 처음 갖는 `0600`이거나, 완성된 파일의 모드이거나, umask가
  모드를 정하는 파일이라면 umask가 준 값입니다. 이 파일을 읽는 주체도 치우는 주체도
  없으니 직접 삭제하십시오. 실패로 끝난 쓰기는 자신의 임시 파일을 스스로
  지웁니다. 아래에서 설명하는, 다른 계정이 소유한 `secrets/` 아래의 root 실행
  쓰기는 이 파일에 `.tmp-bootroot-<pid>-<n>`이라는 이름을 붙입니다.

rename 후 상위 디렉터리를 flush할지는 파일마다 따로 정합니다. 그 flush는 매 쓰기
마다 디스크 왕복 한 번을 쓰기 때문입니다.

flush하는 파일 — 전원이 끊겨도 게시된 파일이 남습니다.

- `state.json`, `.env`, `agent.toml`
- `init`의 `--summary-json`, `--root-token-output` 파일
- step-ca CA 비밀번호와 OpenBao 복구 키
- 모든 `AppRole` `role_id`/`secret_id`, `eab.json`, OpenBao 언실 키, 원격
  부트스트랩 아티팩트

flush하지 않는 파일 — 크래시로 잃어도 장애가 아니라 재작성 비용에 그칩니다.

- 발급된 인증서와 키, CA 번들
- `ca.json`과 그 OpenBao Agent 템플릿
- `openbao.hcl`, HTTP-01 리스폰더 설정과 템플릿
- OpenBao Agent 설정, 생성된 compose 오버라이드

두 번째 목록은 스스로 다시 만들어집니다. 다음 갱신, OpenBao Agent 사이드카의 다음
렌더링, 또는 해당 명령의 재실행으로 복구됩니다. 첫 번째 목록은 그렇지 않습니다.
bootroot가 재개를 위해 다시 읽는 파일이거나, 스택이 로그인에 사용하는 자격 증명
파일이어서, 하나를 잃으면 다음 쓰기가 아니라 운영자나 다음 회전이 있어야 되돌릴 수
있기 때문입니다. `role_id`가 옆의 `secret_id`와 함께 flush 목록에 있는 것도 같은
이유입니다. bootroot가 OpenBao에서 다시 읽어올 수는 있지만 그 시점은 다음 `rotate`
실행이고, 그때까지 해당 에이전트나 사이드카는 로그인하지 못합니다.
예외로 `service add`는 재배치한 `eab.json`을 처음 쓸 때 의도적으로 디렉터리를
flush하지 않습니다. 이후 EAB 갱신에서 에이전트가 같은 경로를 다시 게시할 때에는
디렉터리를 flush합니다.

권한은 두 갈래로 나뉩니다. 담고 있는 내용에 따라 모드가 정해지는 파일은 새로
만들 때든 다시 쓸 때든 매번 그 모드를 다시 적용합니다. 시크릿 트리 안과 `init`
출력 두 파일은 `0600`, 발급된 인증서와 CA 번들은 `0644`입니다. 모드를 아무도 정해
두지 않은 파일은 대상에 이미 있는 모드를 그대로 씁니다. 손으로 좁혀 둔 파일은 이후
모든 쓰기에서도 좁은 채로 남고, 새로 만들 때는 프로세스 umask가 허용하는 값 —
일반적인 `open(2)`가 `0666`에 umask를 적용해 내놓는 바로 그 값 — 을 받습니다.
여기에 해당하는 파일은 `state.json`, `ca.json`, `openbao.hcl`, `init`이 롤백에서
되돌리는 파일이 전부이며, `umask 077`인 호스트에서는 `0600`으로, 기본값인
`umask 022`에서는 `0644`로 만들어집니다.

compose 오버라이드는 어느 갈래에도 속하지 않습니다. 이 파일들은 `secrets/` 밖의
`<compose-dir>/compose-overrides/`에 있으며, umask와 관계없이 언제나 `0755`
디렉터리 안에 `0644`로, 기록한 계정의 소유로 작성됩니다. 손으로 좁혀 둔 모드는
유지되지 않습니다. 그 이름에 놓인 심볼릭 링크는 따라가지 않고 파일로 교체됩니다.
모든 명령은 오버라이드를 `docker compose`에 넘기기 전에 compose 디렉터리가 그룹이나
다른 사용자가 쓸 수 없는지, 그리고 `compose-overrides/`와 파일이 링크가 아니고
root, bootroot를 실행하는 계정 또는 compose 디렉터리의 소유자가 소유하며 그룹이나
다른 사용자가 쓸 수 없는지 확인합니다. 그렇지 않으면 경로를 명시한 오류와 함께
멈춥니다. [운영][compose-overrides]을 참고하세요.

[compose-overrides]: operations.md#compose-overrides-beside-the-compose-file

`secrets/` 아래의 소유자는 트리를 따릅니다. 다른 계정이 소유한 `secrets/`
위에서 `infra install`, `init`, `openbao save-unseal-keys`를 root로 실행하면,
이 명령들이 그 안에 만드는 모든 디렉터리는 `0700`이며 그 디렉터리가 만들어지는
상위 디렉터리의 소유자를 갖고, 그 안에 기록하는 HTTP-01 관리 TLS 디렉터리,
OpenBao Agent CA 번들, 저장된 OpenBao 언실 키는 놓이는 디렉터리의 소유자를
갖습니다. 따라서 `secrets/`를 소유한 계정은 다음 `infra up`을 기다리지 않고 이
파일들을 읽을 수 있습니다. 그런 `secrets/` 위에서 `service add`와
`rotate approle-secret-id`를 root로 실행해도 그 안에 기록하는 것은 같은 규칙을
따릅니다. 이 명령들이 그 안에 만드는 모든 디렉터리는 `0700`이며 그 디렉터리가
만들어지는 상위 디렉터리의 소유자를 갖고, 새로 만드는 파일은 놓이는 디렉터리의
소유자를 가지며, 교체하는 파일은 기존 소유자를 그대로 유지합니다.

`.env`는 두 번째 갈래에서 유일한 예외입니다. 이미 있는 파일의 모드를 그대로
유지하는 것은 같지만, 새로 만들 때는 umask에 맡기지 않고 `0600`으로 만듭니다.
`infra install`이 이 파일에 `POSTGRES_PASSWORD`를 기록하는데, 이 파일은 `0700`
시크릿 트리가 아니라 compose 디렉터리에 있기 때문입니다. 이 파일을 읽는 주체 —
`docker compose`와 bootroot 자신 — 는 모두 root로 실행됩니다. 더 넓은 권한이
필요하면 한 번 `chmod` 해 두십시오. 이후 모든 쓰기가 설정한 값을 유지하며, 접근
권한을 잃은 읽기 측은 조용히 넘어가지 않고 다음 compose 실행에서 실패합니다.
같은 이유로 이 동작이 생기기 전에 설치한 환경은 `.env`가 처음 만들어진 모드를
그대로 유지하므로, 이미 디스크에 있는 비밀번호를 좁히려면 직접 `chmod 0600` 을
실행하십시오.

이 경로 중 하나를 심볼릭 링크로 다른 위치의 파일에 연결해 두었다면 동작은 파일에
따라 다릅니다. rename은 링크를 따라가는 대신 주어진 이름 자체를 교체하기
때문입니다.

- **위치를 옮겨 두었을 수 있는 설정 파일은 링크를 따라 기록합니다.** `.env`,
  `ca.json`과 그 템플릿, `openbao.hcl`, HTTP-01 리스폰더 설정과 템플릿, OpenBao
  Agent 설정, `state.json`, `init` 출력 두 파일은
  링크를 먼저 해석해 그 대상에 게시하므로 링크는 이전에 가리키던 파일을 그대로
  가리킵니다. 서로를 가리키며 순환하는 링크는 대상이 없으므로 거부됩니다.
  `bootroot-remote bootstrap`이 대상 호스트에 기록하는 `agent.toml`도 여기에
  속합니다. 그 호스트에서 이 파일을 만드는 것이 바로 이 명령이므로,
  `--agent-config-path`에 놓인 링크는 운영자가 직접 마련한 것입니다. 바로 옆의
  `--eab-file-path`는 자격 증명 경로이므로, 그곳의 링크는 대체됩니다. 다만
  다른 계정이 소유한 `secrets/` 위에서 root로 실행한 `infra install`, `init`,
  `reinit`, `infra up`(저장된 언실 키),
  `openbao save-unseal-keys`, `rotate infra-cert`(HTTP-01 관리 인증서)는
  예외입니다. 이 명령들은 그 안에서 거치는 모든 디렉터리와 게시할 생성 파일에
  놓인 심볼릭 링크를 따라가지 않고 거부하며, 해당 경로를 명시한 오류와 함께
  멈춥니다. 그 안에서 생성 파일을 삭제할 때, 실패한 `init` 뒤에 파일을 복원할
  때, 내용을 다른 곳에 전달하는 파일(CA 인증서, `ca.json`, step-ca 비밀번호,
  저장된 언실 키)을 읽을 때도 같은 방식으로 심볼릭 링크를 거부합니다. 따라서 그
  경우에는 생성 파일을 심볼릭 링크로 옮겨 두는 방식이 적용되지 않습니다.
  그러한 `secrets/` 위에서 root로 실행한 모든 `rotate` 하위 명령, `ca update`,
  `openbao delete-unseal-keys`, `service add`, `service remove`,
  `registrar issue`도 `secrets/` 아래에서 파일을 쓰거나 복사하거나 삭제하거나
  다시 읽는 모든 곳에서 같은 내용이 적용됩니다(`secrets/` 밖의
  `--secret-id-path`나 `registrar issue`의 출력 경로처럼 직접 지정한 경로는
  지정한 그대로 둡니다). 이 경우 `registrar issue`는 발급한 인증서를
  `secrets/` 아래가 아니라 그 옆의 전용 디렉터리에서 준비합니다. 그러한
  `secrets/` 위에서 root로 계속 실행되는 두 프로세스도 마찬가지입니다.
  `--config <secrets-dir>/registrar-internal/agent.toml`로 시작한 registrar
  엔드포인트 데몬은 그 설정을 읽을 때, `registrar-internal/ca-bundle.pem`을
  병합할 때, `registrar-internal/acme-account.json`을 만들거나 읽을 때, 그곳에서
  게시 잠금을 잡을 때, 실패한 갱신을 되돌릴 때 그렇게 동작합니다. root로 실행한
  로컬 파일 서비스의 `bootroot-agent`(`--cert-owner`를 쓰는 프로필)는
  `secrets/services/<service>/` 아래에 `secret_id`와 `eab.json`을 쓸 때, 그곳의
  `role_id`, `secret_id`, `--eab-file`을 읽을 때 그렇게 동작합니다. 이 경우
  데몬은 `BOOTROOT_*` 환경 변수 재정의를 적용한 뒤에도 내부 프로필, 계정 키,
  CA 번들이 `--config`가 가리키는 디렉터리 아래의 고정 배치에 있지 않거나
  `[openbao]` 테이블을 담은 설정도 거부합니다. 거부된 설정이면 데몬은 시작
  시점에 멈추고, 거부된 `SIGHUP` 재적재는 `Reload failed`로 기록되며 데몬은
  기존 설정으로 계속 실행됩니다. `secret_id_path`를 이 기본 배치 밖으로 옮긴
  로컬 파일 에이전트는 계속 경로로 해당 파일을 읽고 씁니다.
- **컨트롤 노드 자신의 `agent.toml`, 발급된 인증서와 키, CA 번들, 모든 자격
  증명은 경로 자체에 게시되며**, 그 자리에 있던 링크는 일반 파일로 대체됩니다.
  OpenBao 언실 키와 시크릿 트리의 EAB 파일은 이번 릴리스에서 이 그룹에
  합류했고, 나머지 파일은 이미 여러 릴리스 전부터 rename으로 게시되어 왔습니다.
  이 경로의 링크는 파일을 만드는 명령을 견디지 못합니다. 자격 증명의 경우
  링크를 따라가는 것은 자격 증명 바이트가 bootroot가 관리하는 경로 밖으로
  우회된다는 뜻이기도 합니다. 이 대체는 조용히 일어나지 않습니다. bootroot는
  해당 경로와 링크가 가리키던 파일을 명시한 `WARN`을 한 번 남깁니다. 다만 그
  경고가 실제로 눈에 보이는지는 쓰기를 수행한 프로그램에 따라 다릅니다. 이
  파일들을 기록하는 프로그램 중 로그 구독자를 설치하는 것은 `bootroot-agent`
  뿐이어서, 이 데몬이 서비스 호스트에서 갱신하며 대체한 링크만 다른 로그와 함께
  보고됩니다. `bootroot` CLI와
  `bootroot-remote`는 구독자를 설치하지 않으므로, 이 두 프로그램이 수행하는 대체
  — 즉 실행 중인 데몬이 아니라 운영자 명령이 기록하는 이 그룹의 모든 경로 — 는
  아무 곳에도 표시되지 않은 채 일어납니다. 이 파일들을 기록하는 명령을 실행한
  뒤에 그 자리에 링크를 두었다면 `ls -l`로 경로를 확인하십시오.

## bootroot infra up

Docker Compose로 OpenBao/PostgreSQL/step-ca/HTTP-01 리스폰더를 기동하고
상태를 점검합니다.
이 명령은 **step-ca가 실행되는 동일 머신에서** OpenBao/PostgreSQL/
HTTP-01 리스폰더가 함께 구동된다는 전제를 둡니다. 서로 다른 머신에
분산해 운영하려면 CLI 대신 수동으로 구성/기동해야 합니다.

### 입력

- `--compose-file`: compose 파일 경로 (기본값 `docker-compose.yml`)
- `--services`: 기동 대상 서비스 목록 (기본값 `openbao,postgres,step-ca,bootroot-http01`)
- `--image-archive-dir`: 로컬 이미지 아카이브 디렉터리(선택)
- `--restart-policy`: 컨테이너 재시작 정책 (기본값 `always`)
- `--openbao-url`: OpenBao API URL (기본값 `http://localhost:8200`)
- `--openbao-allow-classical-key-exchange`: `<secrets_dir>/certs/`에 로컬
  CA 번들이 없고 OS 신뢰 저장소로 검증하는 HTTPS OpenBao 연결에 라이브러리
  기본값(X25519MLKEM768 우선, 이후 고전 그룹)과 TLS 1.2 이상을 허용합니다.
  번들이 있으면 항상 TLS 1.3과 X25519MLKEM768을 사용하며, HTTP에도 효과가
  없습니다. 기본값은 `false`이며 이후 명령은 `state.json`의 값을 따릅니다.
  `bootroot init`은 이 플래그 값을 이후 명령에서 사용하도록 기록합니다.
- `--openbao-unseal-from-file`: 파일에서 OpenBao 언실 키 읽기
  (dev/test 전용, 환경 변수: `OPENBAO_UNSEAL_FILE`)

### 출력

- 컨테이너 상태/헬스 요약
- 완료 메시지

`state.json`에 비루프백 OpenBao 바인딩 의도가 저장되어 있으면
(`infra install --openbao-bind`으로 설정), `infra up`은 TLS 사전 조건을
검증한 뒤 compose 오버라이드를 자동으로 적용하여 OpenBao가 저장된
주소에서 리슨하도록 합니다.

`bootroot init`이 실행된 뒤에는 HTTP-01 admin 바인딩이 무엇이든
`infra up`이 `init`이 `compose-overrides/`에 생성한 리스폰더 설정
오버라이드도 적용합니다. 렌더링된 리스폰더 설정을 마운트하는 것이 바로
이 오버라이드이므로, `infra up`이 리스폰더를 다시 생성하더라도 해당
배포의 HMAC이 담긴 설정이 유지됩니다. `init` 실행 전에는 오버라이드가
없으며, 리스폰더는 번들의 `responder.toml.compose`로 동작하는데, 이
설정에서는 챌린지에는 응답하지만 등록은 `503`으로 거부합니다.

`bootroot init`이 실행된 뒤에는 compose 파일이 `postgres`를 선언하는 한
`infra up`이 `init`이 `compose-overrides/docker-compose.postgres-tls.yml`에
작성한 PostgreSQL TLS 오버라이드도 적용합니다. 이 오버라이드는
PostgreSQL을 TLS 1.3과 X25519MLKEM768로만 시작하고 인증서와
`pg_hba.conf`를 마운트합니다. 이것이 없으면 Compose가 PostgreSQL을 TLS
없이 다시 생성해 step-ca의 `verify-full` 연결이 거부됩니다. 보호 대상
서비스를 루프백이 아닌 주소에 게시하는 오버라이드는 거부됩니다.

`infra up`에는 `--openbao-user`가 없으며 `.env`에 기록된
`BOOTROOT_OPENBAO_USER`를 그대로 둡니다. 값이 기록되어 있으면 위의 TLS
검증은 그 uid 소유인 OpenBao 키를 읽지 않고, 키가 `<uid>:0` 소유, 모드
`0600`인 일반 파일인지 확인합니다.

`infra up`에는 `--postgres-user`도 없으며 `.env`에 기록된
`BOOTROOT_POSTGRES_USER`를 그대로 둡니다.

이 버전으로 업그레이드한 뒤 처음 실행하는 `infra up`은 서비스 정의가
바뀌었으므로 `openbao`와 `postgres` 컨테이너를 재생성합니다. OpenBao는
봉인된 상태로 올라오며, 다른 재시작 때와 같이 언실합니다.

### 실패 조건

다음 조건이면 실패로 판정합니다.

- docker compose/pull 실패
- 컨테이너 미기동 또는 헬스 체크 실패
- `BOOTROOT_OPENBAO_USER`가 기록되어 있으나 OpenBao TLS 키가 `<uid>:0`
  소유, 모드 `0600`인 일반 파일이 아닌 경우
- 비루프백 OpenBao 바인딩 의도가 저장되어 있으나 TLS 인증서/키 또는
  `openbao.hcl` TLS 설정이 누락된 경우
- 비루프백 OpenBao 바인딩 의도가 저장되어 있으나 compose 오버라이드
  파일이 누락된 경우
- `infra up`에 필요한 오버라이드가 `0.7.0`까지의 릴리스가 쓰던 `secrets/`
  아래 위치에만 있는 경우. 오류에 두 경로가 모두 나옵니다
  ([운영](operations.md#compose-overrides-beside-the-compose-file) 참고)
- compose 디렉터리가 디렉터리가 아니거나, 그룹이나 다른 사용자가 쓸 수 있는
  경우
- `compose-overrides/` 또는 그 안의 오버라이드가 링크이거나, root, bootroot를
  실행하는 계정, compose 디렉터리의 소유자 이외의 계정이 소유하거나, 그룹이나
  다른 사용자가 쓸 수 있는 경우

### 예시

```bash
bootroot infra up
```

## bootroot infra install

제로 설정(zero-config) 최초 설치를 수행합니다. 임의의 PostgreSQL
비밀번호가 포함된 `.env`를 생성하고, `secrets/` 및 `certs/` 디렉터리를
만들고, Docker Compose 서비스를 기동합니다(기본값은 로컬 이미지 빌드).
새로 클론한 환경의 권장 진입점입니다. 이미 구성된 환경을 재시작하려면
`bootroot infra up`을 사용하세요.

사전 빌드/에어갭 설치(소스 트리 없음, 설치 시점 네트워크 없음)에서는
`--compose-file docker-compose.deploy.yml`, `--image-archive-dir <dir>`,
`--no-build`를 함께 사용하세요. 배포용 compose에는 `build:` 컨텍스트가
없고(모든 서비스가 사전 빌드된, 주입 가능한 `image:` 태그를 참조),
아카이브 디렉터리가 `docker load`로 이미지를 공급하며, `--no-build`가
소스에서 재빌드하지 않고 그대로 사용합니다. 아래
[에어갭 설치](#에어갭-설치)를 참고하세요.

### 입력

- `--compose-file`: compose 파일 경로 (기본값 `docker-compose.yml`)
- `--instance-name <name>`: 이 설치본의 정체성 (기본값 `bootroot`).
  Docker Compose 프로젝트 이름이 되므로, 생성되는 컨테이너에는
  `com.docker.compose.project=<name>` 레이블이 붙고 볼륨은
  `<name>_openbao-data`, `<name>_postgres-data` 등으로 만들어집니다.
  값은 compose 디렉터리의 `.env`에 `BOOTROOT_INSTANCE`로 기록되며,
  이후 모든 명령(`status`, `infra up`, `init`, `reinit`, `clean`,
  `rotate`, `monitoring …`)이 자체 플래그 없이 그곳에서 다시 읽습니다.
  허용 형식: 소문자 ASCII 문자, 숫자, `-`이며 문자 또는 숫자로 시작하고
  최대 39자입니다(63옥텟 DNS 레이블 안에서 가장 긴 컨테이너 이름
  접미사를 담을 수 있도록 도출된 한계). 플래그 없이 `infra install`을
  다시 실행하면 기록된 값을 `bootroot`로 되돌리지 않고 유지합니다.
- `--services`: 기동 대상 서비스 목록 (기본값 `openbao,postgres,step-ca,bootroot-http01`)
- `--image-archive-dir`: 로컬 이미지 아카이브 디렉터리(선택).
  설정하면 디렉터리 내 모든 `.tar`/`.tgz`/`.tar.gz` 아카이브를
  `docker load`하고 `docker compose pull`을 건너뛰므로, 네트워크
  없이도 이미지를 로컬에 준비할 수 있습니다.
- `--no-build`: 기본 `--build` 대신 `docker compose up --no-build --pull
  never`를 실행합니다. 이미 로드된 이미지를 그대로 사용하며 태그된
  이미지가 없으면 레지스트리에 접근하지 않고 명확히 실패합니다(누락
  이미지를 조용히 빌드하는 일반 `up`, 또는 Compose 기본 `missing` 풀
  정책에서 누락된 이미지 전용 서비스를 여전히 풀하는 단순 `--no-build`와
  다름). 기본값은 `--build`로 유지되어 새로 클론한 개발 경험은
  변하지 않습니다. 에어갭 설치에서는 `--image-archive-dir`과 함께
  사용하세요.
- `--restart-policy`: 컨테이너 재시작 정책 (기본값 `always`)
- `--openbao-url`: OpenBao API URL (기본값 `http://localhost:8200`)
- `--openbao-allow-classical-key-exchange`: CLI 일관성을 위해 허용합니다.
  `infra install`은 OpenBao API에 연결하지 않으므로 이 플래그나 기록된
  설정을 읽거나 적용하지 않습니다. `state.json`을 다시 쓸 때 기록된 값을
  유지하며, 값을 변경하려면 `bootroot init`을 사용하세요.
- `--openbao-bind <IP>:<port>`: 멀티호스트 배포를 위해
  OpenBao를 비루프백 주소에 바인딩합니다(선택).
  바인딩 의도를 state에 기록하고 compose 오버라이드
  파일을 생성합니다. 오버라이드는 `infra install` 중에는
  적용되지 **않으며**, TLS 검증 후 `bootroot init` 또는
  `infra up`에서 처음 적용됩니다.
  기본값은 `127.0.0.1:8200`입니다.
- `--openbao-tls-required`: `--openbao-bind`에
  비루프백 주소를 지정할 때 필요한 확인 플래그입니다.
  비루프백 포트가 게시되기 전에 TLS가 적용됨을
  확인합니다.
- `--openbao-bind-wildcard`: `--openbao-bind`에
  와일드카드 주소(`0.0.0.0` 또는 `[::]`)를 사용할 때
  필요한 확인 플래그입니다. 이 플래그 없이 와일드카드
  바인딩은 거부됩니다.
- `--openbao-advertise-addr <IP>:<port>`:
  `--openbao-bind`에 와일드카드 주소를 사용할 때
  필수입니다. 원격 부트스트랩 아티팩트가 OpenBao에
  도달하는 데 사용할 라우팅 가능한 주소를 지정합니다.
  특정 IP여야 하며 와일드카드나 루프백은 허용되지
  않습니다. 설치 시 `state.json`에 `openbao_advertise_addr`로
  저장됩니다. CN 측 `openbao_url`은 TLS 검증 후
  `bootroot init`이 바인드 주소 기반 HTTPS URL로 다시
  작성할 때까지 설치 시 루프백 URL로 유지됩니다.
- `--stepca-bind <IP>:<port>`: 다중 호스트 배포를 위해 step-ca의 ACME
  디렉터리를 비루프백 주소로 게시합니다(선택). `state.json`에
  `stepca_bind_addr`를 기록하고 compose 오버라이드를
  `compose-overrides/docker-compose.stepca-exposed.yml`에 생성합니다.
  오버라이드는 `infra install` 시점에는 적용되지 **않고**
  `bootroot init`과 `infra up`이 적용합니다. 기본값은
  `127.0.0.1:9000` 그대로입니다. step-ca의 ACME 디렉터리는 항상 TLS를
  종단하므로 `--stepca-tls-required` 동반 플래그는 없습니다. 이 주소는
  step-ca 자체 인증서의 SAN이 되기도 합니다(아래 참조).
- `--stepca-bind-wildcard`: `--stepca-bind`에 와일드카드
  주소(`0.0.0.0` 또는 `[::]`)를 사용할 때 필요한 확인 플래그입니다.
- `--stepca-advertise-addr <IP>:<port>`: `--stepca-bind`에 와일드카드
  주소를 사용할 때 필수입니다. 라우팅 가능한 ACME 디렉터리 주소를
  `state.json`에 `stepca_advertise_addr`로 기록합니다. 특정 IP여야
  하며, 와일드카드가 아닌 구체적 바인드와 함께 지정하면 거부됩니다.
- `--postgres-host-port <N>`: 호스트 측 `PostgreSQL` 게시 포트입니다.
  `.env`의 `POSTGRES_HOST_PORT`와 프로세스 환경 변수보다 우선합니다.
  미지정 시 게시 기본값은 **5433**으로, 통상적인 5432 포트는
  운영자 측 애플리케이션 DB가 사용할 수 있도록 비워 둡니다.
- `--openbao-host-port <N>`: 호스트 측 OpenBao 게시 포트입니다.
  `.env`의 `OPENBAO_HOST_PORT`와 프로세스 환경 변수보다 우선합니다.
  기본값은 **8200**입니다.
- `--stepca-host-port <N>`: 호스트 측 step-ca 게시 포트입니다.
  `.env`의 `STEPCA_HOST_PORT`와 프로세스 환경 변수보다 우선합니다.
  기본값은 **9000**입니다.
- `--http01-admin-host-port <N>`: 호스트 측 HTTP-01 응답기 admin API
  게시 포트입니다. `.env`의 `HTTP01_ADMIN_HOST_PORT`와 프로세스 환경
  변수보다 우선합니다. 기본값은 **8080**입니다.
- `--openbao-user <uid>:<gid>`: OpenBao 서버를 이미지의 `openbao`
  사용자 대신 이 호스트 uid와 gid로 실행합니다(선택). 값은 ASCII 숫자로
  된 10진수 두 개를 `:` 하나로 구분한 것이며, 각각 `1`부터
  `4294967294`까지입니다. 앞뒤 공백은 제거되며, `0`, `4294967295`, 이름,
  부호, 한쪽이 빠진 값이나 세 번째 필드는 아무것도 쓰기 전에 거부됩니다.
  사용자 데이터베이스에서 조회하지 않으므로 호스트에 존재하지 않아도
  됩니다. 값은 정규화된 10진수(`01:02`는 `1:2`)로 compose 디렉터리의
  `.env`에 `BOOTROOT_OPENBAO_USER`로 기록되고, 두 기본 compose 파일이 이를
  보간으로 읽으므로, 기본 파일만 지정하는 경우를 포함해 그 디렉터리에서
  실행되는 모든 `docker compose`가 OpenBao를 그 uid로 시작합니다. OpenBao의
  엔트리포인트는 시작할 때마다 raft 볼륨과, 감사 디렉터리 및 활성
  `audit.log`(레지스트라의 `rotation-intent.json`이나 회전된 감사 세대는
  제외)의 소유자를 그 값으로 바꿉니다. `init`과 `rotate infra-cert`가
  발급하는 TLS 키는 `0644` 대신 `<uid>:0` 소유, 모드 `0600`이 되며, 디스크에
  OpenBao TLS 키가 이미 있으면 `infra install`이 스택을 시작하기 전에 그
  키를 해당 uid에게 넘기므로, 설치된 스택에서 옵션을 새로 지정하거나 값을
  바꿔도 OpenBao가 키를 읽을 수 있습니다. 이후 옵션 없이 실행한
  `infra install`은 기록된 값을 유지하며, 값을 지우는 명령은 없습니다.
  설치된 스택에서 `.env`의 값을 제거하는 것은 지원하지 않습니다. 이미지의
  `openbao` 사용자로 돌아간 OpenBao는 지정한 uid에게 넘겨진 raft 볼륨도
  TLS 키도 열 수 없기 때문입니다. `.env`의 잘못된 값은 이를 읽는 모든
  bootroot 명령이 거부하며, OpenBao의 엔트리포인트도 0이 아닌 10진수 두
  개를 `:` 하나로 이은 값이 아니면 소유자를 바꾸기 전에 시작을 거부합니다.
  Docker Compose는 export된 `BOOTROOT_OPENBAO_USER`를 빈 값이라도
  `.env`보다 우선하므로, 셸이 `.env`에 기록된 값과 다른 값을 export하고
  있거나, `.env`에 값이 기록되어 있는데 빈 값을 export하고 있으면 bootroot는
  실행을 거부합니다.
- `--postgres-user <uid>:<gid>`: step-ca의 PostgreSQL을 이미지의 `postgres`
  사용자(uid 999) 대신 이 호스트 uid와 gid로 실행합니다(선택). 이는
  PostgreSQL 컨테이너의 호스트 신원이며 데이터베이스 역할이 아닙니다.
  step-ca가 접속하는 역할은 `init --db-user`로 정하는 `POSTGRES_USER`
  그대로입니다. 값은 `--openbao-user`와 똑같이 검증되며, 아무것도 쓰기
  전에 거부됩니다. 값은 정규화된 10진수로 compose 디렉터리의 `.env`에
  `BOOTROOT_POSTGRES_USER`로 기록되고, 두 기본 compose 파일이 이를
  보간으로 읽으므로, 기본 파일만 지정하는 경우를 포함해 그 디렉터리에서
  실행되는 모든 `docker compose`가 PostgreSQL을 그 uid로 시작합니다.
  PostgreSQL의 엔트리포인트는 시작할 때마다 아직 root로 실행되는 동안
  데이터 볼륨에서 소유자가 다른 항목의 소유자를(링크의 대상은 제외) 그
  uid와 gid로 바꾼 뒤 그 값으로 전환합니다. 기존 클러스터는 그 uid로
  시작되고, 새 볼륨은 그 uid로 초기화됩니다. `init`, `rotate infra-cert`,
  `rotate ca-key`가 발급하는 TLS 키는 `999:0` 대신 `<uid>:0` 소유가 되며
  모드는 그대로 `0600`이고, `postgres/tls/`와 `server.crt`는 `secrets/`
  소유자의 것으로 남습니다. 디스크에 PostgreSQL TLS 키가 이미 있으면
  `infra install`이 스택을 시작하기 전에 그 키를 해당 uid에게 넘기므로,
  설치된 스택에서 옵션을 새로 지정하거나 값을 바꿔도 PostgreSQL이 키를
  읽을 수 있습니다. 이후 옵션 없이 실행한 `infra install`은 기록된 값을
  유지하며, 값을 지우는 명령은 없습니다. 설치된 스택에서 `.env`의 값을
  제거하는 것은 지원하지 않습니다. uid 999로 돌아간 PostgreSQL은
  `rotate infra-cert`가 키를 다시 발급하기 전까지 지정한 uid에게 넘겨진
  키를 읽을 수 없기 때문입니다. `.env`의 잘못된 값은 이를 읽는 모든
  bootroot 명령이 거부하며, PostgreSQL의 엔트리포인트도 0이 아닌 10진수
  두 개를 `:` 하나로 이은 값이 아니면 소유자를 바꾸기 전에 시작을
  거부합니다. Docker Compose는 export된 `BOOTROOT_POSTGRES_USER`를 빈
  값이라도 `.env`보다 우선하므로, 셸이 `.env`에 기록된 값과 다른 값을
  export하고 있거나, `.env`에 값이 기록되어 있는데 빈 값을 export하고
  있으면 bootroot는 실행을 거부합니다.
- `--registrar-endpoint-host <label>`: 이 호스트에서 레지스트라
  엔드포인트를 활성화합니다(선택). bootroot 호스트의 단일 DNS 레이블이며
  FQDN이나 조합된 이름은 허용되지 않습니다. `bootroot registrar issue
  --host`와 같은 규칙으로 검증합니다. `--registrar-endpoint-domain`이
  함께 필요합니다.
- `--registrar-endpoint-domain <domain>`: bootroot 내부 SAN을 구성할
  배포 도메인입니다. `bootroot registrar issue --domain`과 같은 규칙으로
  검증합니다. `--registrar-endpoint-host`가 함께 필요합니다.

#### 레지스트라 엔드포인트 술어

`--registrar-endpoint-host`와 `--registrar-endpoint-domain`은
`bootroot init`이 레지스트라 엔드포인트 호스트를 프로비저닝할 때 읽는
술어, 즉 `registrar_endpoint = { enabled: true, domain, host }`를 작업
디렉터리의 `state.json`에 기록합니다. 바인딩 플래그가 의도를 기록하는
바로 그 파일입니다. 두 플래그는 서로를 요구하므로 하나만 넘기면 종료 코드
`2`의 사용법 오류가 됩니다. 값은 플래그에서만 오며, 머신의 호스트 이름에서
유도하지 않습니다.

값 검증과 기록된 술어 확인은 무엇이든 생성·시작·기록하기 전에 이루어지므로,
거부된 실행은 호스트를 처음 상태 그대로 둡니다. 두 플래그를 모두 넘기면
`infra install`은 `state.json`에 이미 기록된 내용에 따라 다음과 같이
동작합니다.

1. **아직 `state.json`이 없음**: 설치 시점의 `openbao_url`, 기본
   `kv_mount`, 활성화된 술어로 파일을 생성합니다.
2. **`registrar_endpoint`가 없거나 `enabled = false`**: 주어진 값으로
   활성화된 술어를 기록합니다. 다른 멤버는 그대로 둡니다.
3. **같은 `host`와 `domain`의 활성화된 항목**: 술어에 대해서는 아무것도
   쓰지 않고, 재실행도 같은 결과로 읽히도록 같은 "기록됨" 줄을 출력합니다.
   같은 실행의 바인딩 플래그는 여전히 평소대로 `state.json`을 다시 씁니다.
4. **다른 `host`나 `domain`의 활성화된 항목**: 기록된 값과 요청된 값을
   모두 밝히며 거부합니다.

다른 `host`나 `domain`을 거부하는 이유는 bootroot 내부 자격 증명의 SAN인
`001.bootroot-registrar-internal.<host>.<domain>`이 이 두 값으로 구성되기
때문입니다. 값을 바꾸면 이미 디스크에 있는 자격 증명이 쓸모없어집니다.
`infra install`은 이 값을 바꾸는 방법을 제공하지 않습니다.

**두 플래그 모두 없으면 `infra install`은 기록된 `registrar_endpoint`를
활성화 여부와 관계없이 그대로 둡니다.** 플래그가 없을 때 의도를 지우는
바인딩 플래그와 일부러 다르게 동작합니다. `init`과 `reinit`은 이 술어를 배포
의도로 보존하므로, 플래그 없는 재실행에서 이를 지우면 `init --agent-config`가
거부하는 엔드포인트 호스트가 남습니다. 엔드포인트를 끄는 방법은
[예약량 크기 잡기](operations.md#sizing-the-reserve)에 설명된 두 곳을 수정하는
절차 그대로입니다.

여기서 생성된 `state.json`은 바인딩 플래그가 파일을 생성했을 때와 마찬가지로
`bootroot init`이 덮어쓸지 묻습니다. 비대화식으로 답하려면
`--overwrite-state`를 넘기세요. `init`은 그 재작성 과정에서도 술어를
유지합니다.

#### 인스턴스 정체성과 Compose 프로젝트

`--instance-name`은 설치본의 정체성 전체입니다. bootroot는 모든
`docker compose` 호출에 `-p <name>`으로 전달하므로, 정체성을 선언한
설치본은 다른 설치본의 프로젝트 — 따라서 볼륨 — 를 더 이상 공유하지
않습니다.

명령이 대상으로 삼는 프로젝트는 다음 순서로 결정됩니다.

1. 호출 환경의 `COMPOSE_PROJECT_NAME`(비어 있지 않은 경우);
2. `--instance-name` (`infra install`에만 존재);
3. 명령에 전달된 compose 파일 옆 `.env`의 `BOOTROOT_INSTANCE`;
4. 리터럴 `bootroot`.

내보낸 `COMPOSE_PROJECT_NAME`은 단일 호출에 한해 Compose 프로젝트
이름만 덮어씁니다. 이는 Docker Compose 자체 기능이므로 값이 그대로
사용되며, `--instance-name` 규칙으로 **검증되지 않고** `.env`에
**기록되지도 않습니다**. 이 변수를 내보낸 상태로 새로 설치하면 스택은
내보낸 프로젝트에 생성되지만 기록되는 정체성은 변수가 없었을 때의
값이므로, 이후 그 스택을 다루는 모든 명령에도 같은 변수를 내보내야
합니다. 일회성 스택에는 이 변수를(이 저장소의 E2E 하니스가 그렇게
합니다), 지속적인 설치에는 `--instance-name`을 사용하세요.

이 변수가 `--instance-name`보다 우선하는 이유는 다른 모든 명령도 프로젝트를
이 변수에서 해석하기 때문입니다. 설치만 이 변수를 무시하면 스택은 한
프로젝트에 만들어지는데 그 설치를 실행한 셸은 다른 프로젝트를 가리키게 되어,
`clean`은 아무것도 지우지 못하고 `status`는 아무것도 보고하지 못합니다.
따라서 둘을 함께 쓰는 것은 충돌이 아니라 정상적인 조합입니다. 내보낸 변수는
프로젝트를, 플래그는 모든 컨테이너 이름의 바탕이 되는 기록된 정체성을
결정하며, 둘은 서로 다른 문자열이어도 됩니다. E2E 하니스가 실행마다 39자
인스턴스 이름과 같은 식별자에서 따로 만든 더 긴 프로젝트를 함께 쓸 수 있는
것이 바로 이 때문입니다.

한 호스트에 두 bootroot 인스턴스를 함께 두려면 각각에 서로 다른
`--instance-name`을 지정해야 합니다. 둘 다 기본 정체성을 취하면 하나의
프로젝트와 하나의 볼륨 집합을 공유하며, 두 번째 설치가 첫 번째의
컨테이너를 가져갑니다.

컨테이너 이름도 정체성을 따릅니다. `--instance-name insight`로 설치하면
`insight-openbao`, `insight-postgres`, `insight-ca`, `insight-http01`,
`insight-prometheus`, `insight-grafana`, `insight-grafana-public`,
`insight-openbao-agent-stepca`, `insight-openbao-agent-responder`가
생성됩니다. 같은 값이 네트워크 내부 DNS 이름이자 인증서 SAN이므로
OpenBao Agent는 `https://insight-openbao:8200`을 바라보고, 응답기
관리 API 기본값은 `http://insight-http01:8080`이며, step-ca의
`dnsNames`에는 그대로인 `localhost`, `stepca.internal`과 함께
`insight-ca`가 들어갑니다. 정체성을 선언하지 않으면 이전과 똑같이
`bootroot-*`로 렌더링됩니다.

#### 호스트 측 게시 포트

네 개의 핵심 서비스는 모두 compose 보간
(`${OPENBAO_HOST_PORT:-8200}`, `${STEPCA_HOST_PORT:-9000}`,
`${HTTP01_ADMIN_HOST_PORT:-8080}`, `${POSTGRES_HOST_PORT:-5433}`)을
통해 포트를 게시하므로, 두 개의 bootroot 인스턴스가 한 호스트를
공유할 수 있습니다. 각 값은 Docker Compose와 동일한 우선순위로
결정됩니다. 플래그 → 프로세스 환경 변수 → `<compose-dir>/.env` →
컴파일 시 기본값 순이며, 파싱할 수 없는 값은 다음 소스로 넘어갑니다.
플래그를 지정하면 그 값이 `<compose-dir>/.env`에 upsert되고
`docker compose` 하위 프로세스 환경에도 주입되므로, 셸에서 상속된
변수보다 우선합니다.

설정 가능한 것은 호스트 측 포트 번호뿐입니다. 게시는 계속
루프백 전용(`127.0.0.1:`)이며, 비루프백 게시는 여전히
`--openbao-bind` / `--stepca-bind` / `--http01-admin-bind`의 역할로,
이들 플래그는 자신이 작성하는 override 파일용 포트를 따로 지닙니다.
두 계열은 독립적이므로 함께 지정할 수 있습니다. 배포되는 compose
파일은 컨테이너 이름을 기록된 정체성에서 유도하므로, 같은 호스트의
두 번째 인스턴스에 별도의 compose 파일은 필요하지 않습니다.

기본값이 아닌 OpenBao 호스트 포트는 자동으로 반영됩니다.
`--openbao-url`을 기본값 `http://localhost:8200` 그대로 두면
`bootroot init`, `bootroot status`, `bootroot reinit`, 그리고
`infra install`이 기록하는 `state.json`이 모두 그 포트로 OpenBao URL을
유도합니다. 명시적으로 지정한 `--openbao-url`은 항상 그대로 사용되며,
`reinit`에서는 기록된 비루프백 OpenBao 바인드 의도가 호스트 포트보다
우선합니다. `rotate`와 `service`는 `state.openbao_url`과 기록된
`state.openbao_allow_classical_key_exchange` 설정을 따르므로
`init`이 값을 기록하면 자동으로 따라갑니다.

step-ca와 HTTP-01 클라이언트 URL은 호스트 포트에서 유도되지
**않습니다**. step-ca나 응답기를 기본값이 아닌 호스트 포트로 실행하는
배포에서는 `--responder-url`, `--agent-server`,
`--agent-responder-url`을 명시적으로 전달해야 합니다.

`docker compose up` 호출 전, `infra install`은 활성 compose
스택이 게시하는 모든 호스트 측 포트(`PostgreSQL`, `OpenBao`,
`step-ca`, `bootroot-http01`)에 대해 TCP 바인드 사전 점검을
수행합니다. 이때 compose 기본값이 아니라 각 서비스의 결정된
포트를 검사합니다. 충돌 시 사용 중인 포트와 `lsof` 기반의 PID/명령
힌트, 그리고 `.env` 변수와 플래그를 모두 안내하는 권장 조치를
표시한 뒤 즉시 중단되어, 일부 서비스가 바인드에
실패한 채 다른 서비스만 실행되는 부분 상태를 방지합니다(#588 §4).
`infra install`은 베이스 compose 파일로만 `docker compose up`을
호출하므로(즉, `--openbao-bind` / `--http01-admin-bind` /
`--stepca-bind` 오버라이드
파일은 `infra up` / `init` 단계에서만 적용되고 설치 시점에는
적용되지 않음), 사전 점검은 오버라이드 의도가 기록되어 있어도
항상 로컬호스트 포트를 검사합니다. 해당 서비스에 대해 이 인스턴스의
실행 중인 컨테이너가 이미 `127.0.0.1`에 게시하고 있는 포트는
(`docker compose port <service> <container port>`가 보고하는 대로)
바인드하지 않고, 컨테이너를 재사용하거나 다시 생성하는
`docker compose up`에 맡기며, `infra install`은 그 포트와 서비스를
알리는 한 줄을 출력합니다. 따라서 `init`이 실패한 뒤처럼, 이미
실행 중인 자신의 스택 위에서 `infra install`을 다시 실행할 수
있습니다. 그 밖의 무엇이든 — 호스트 프로세스, 다른 Compose
프로젝트나 인스턴스, 다른 서비스에 대한 이 인스턴스의 컨테이너,
와일드카드(`0.0.0.0`) 게시 — 이 점유한 포트는 위와 같이 여전히
거부되며, Docker가 질의에 응답하지 못하면 모든 포트가 그렇게
검사됩니다.

#### step-ca 인증서 SAN

`--stepca-bind`와 `--stepca-advertise-addr`는 게시 위치만 바꾸는 것이
아닙니다. `bootroot init`이 이 값들로부터 step-ca 자체 서빙 인증서의
이름 세트를 유도합니다. 세트는 항상 기본 이름 세
개(`localhost`, `bootroot-ca`, `stepca.internal`)에 바인드 주소의
IP를 더하고, advertise 주소가 기록되어 있으면 그 IP도 더한 것입니다.
와일드카드 바인드는 와일드카드 자체 대신 `127.0.0.1`(그리고 `[::]` /
`[::0]`의 경우 `::1`)을 제공하며, 같은 이름이 중복 기록되는 일은
없습니다. IP 항목은 인증서에 `IP Address` SAN으로 기록되므로, 호스트
외부 소비자가 배포된 CA 번들만으로
`https://<IP>:9000/acme/acme/directory`를 호스트 이름 우회 없이
검증할 수 있습니다.

이미 설치된 시스템에서 바인드를 변경하려면 `bootroot init`을 다시
실행해야 반영됩니다. `infra install`은 의도만 기록하며, 뒤따르는
`init`이 `secrets/config/ca.json`의 최상위 `dnsNames`를 유도된 세트로
조정하고(양방향으로 조정하므로 의도를 지우면 기본 이름 세 개로
정확히 복원됩니다) step-ca를 재시작하여 갱신된 설정으로 서빙 인증서를
다시 발급하게 합니다. `step ca init`은 다시 실행되지 않고
`secrets/secrets/root_ca_key` / `secrets/secrets/intermediate_ca_key`도
손대지 않으므로, 기존 발급 인증서와 배포된 CA 번들은 유효한 상태로
유지됩니다.

같은 `init`은 `templates/ca.json.ctmpl`도 유도된 이름 세트로 다시
생성하고 `bootroot-openbao-agent-stepca` 사이드카를 재시작하여 새
템플릿을 읽게 합니다. 이 사이드카는 일정 주기마다 템플릿으로
`ca.json`을 다시 렌더링하므로, 재시작하지 않으면 몇 초 만에 이전 이름
세트가 되돌아오고 step-ca가 다음 재시작에서 주소 SAN을 다시 잃게
됩니다.

같은 `init`의 이후 단계가 실패하면 롤백이 `ca.json`과
`templates/ca.json.ctmpl`을 함께 복원하고 사이드카를 복원된 템플릿으로
다시 재시작하므로, `init` 이전의 이름 세트가 그대로 남습니다. 템플릿과
사이드카는 `ca.json`과 동일한 롤백 범위에 포함되며, `ca.json`보다 한
단계 앞선 상태로 남지 않습니다.

### 출력

- 생성된 `.env` 파일(임의 PostgreSQL 자격증명 포함)
- 생성된 `secrets/` 및 `certs/` 디렉터리
- 컨테이너 상태/헬스 요약
- 완료 메시지
- `--openbao-bind` 사용 시:
  `compose-overrides/docker-compose.openbao-exposed.yml`
  compose 오버라이드 파일 및 `state.json`에 바인딩 의도
  기록

`infra install`은 `init`보다 먼저 실행되므로 `bootroot init`이 작성하는
오버라이드를 하나도 적용하지 않습니다. 초기화된 스택 위에서 다시
실행하면 리스폰더를 설정 오버라이드 없이 다시 생성하듯 PostgreSQL도 TLS
오버라이드 없이 다시 생성합니다. `bootroot infra up`이 둘 다 복원합니다.

### 실패 조건

다음 조건이면 실패로 판정합니다.

- docker compose build/pull 실패
- 컨테이너 미기동 또는 헬스 체크 실패
- `--openbao-bind` 형식이 잘못됨 (유효한 IP 주소의
  `<IP>:<port>` 형식이어야 함)
- 비루프백 주소의 `--openbao-bind` 사용 시
  `--openbao-tls-required` 누락
- `--openbao-bind-wildcard` 없이 와일드카드 주소(`0.0.0.0` 또는
  `[::]`)의 `--openbao-bind` 사용
- 와일드카드 주소의 `--openbao-bind` 사용 시
  `--openbao-advertise-addr` 누락

### 예시

```bash
bootroot infra install
```

특정 바인딩 주소를 사용한 멀티호스트 배포:

```bash
bootroot infra install --openbao-bind 192.168.1.10:8200 --openbao-tls-required
```

와일드카드 바인딩(명시적 확인 및 advertise 주소 필요):

```bash
bootroot infra install \
  --openbao-bind 0.0.0.0:8200 \
  --openbao-tls-required \
  --openbao-bind-wildcard \
  --openbao-advertise-addr 192.168.1.10:8200
```

### 에어갭 설치

사전 빌드/에어갭 설치는 배포용 compose 옆에 소수의 파일만 스테이징하고
(소스 체크아웃 불필요) 릴리스 빌드 이미지를 로컬 tarball에서 미리 로드한
뒤, 재빌드나 풀 없이 스택을 기동합니다.

```bash
bootroot infra install \
  --compose-file docker-compose.deploy.yml \
  --image-archive-dir ./images \
  --no-build
```

기본 설치 서비스(`openbao`, `postgres`, `step-ca`, `bootroot-http01`)는
`docker-compose.deploy.yml` 옆에 소스 트리 설정 파일 두 개만 스테이징하면
됩니다: `openbao/openbao.hcl`과 `responder.toml.compose`. `.env`(임의
PostgreSQL 비밀번호 포함) 생성과 `secrets/`, `certs/` 디렉터리 생성은
`infra install`이 직접 수행합니다.

배포용 compose의 모든 이미지 참조는 환경 변수 — `OPENBAO_IMAGE`,
`POSTGRES_IMAGE`, `BOOTROOT_STEP_CA_IMAGE`, `BOOTROOT_HTTP01_IMAGE` —
에서 주입되므로, 설치 도구가 아카이브로 복원한 이미지를 지정할 수
있습니다. `.env`나 프로세스 환경에 설정하며, 설정하지 않은 변수는 릴리스
기본값으로 대체됩니다. `BOOTROOT_HTTP01_IMAGE`는 기본
`docker-compose.yml`도 읽습니다. 그곳에서는 응답기 빌드가 기록되는 태그
이름이 되며, 한 호스트의 두 설치가 서로의 이미지를 덮어쓰지 않는
방법입니다. 설정하지 않으면 이전과 같이
`bootroot-http01-responder:latest`입니다.

`--no-build`는 `--pull never`를 함의하므로 이 모드에서 `infra install`은
레지스트리에 접근하지 않습니다. 누락된 이미지는 네트워크에서 조용히
가져오거나(에어갭 무력화) 미리 로드한 릴리스 페이로드를 대체하지 않고,
설치를 명확히 실패시킵니다.

#### 런타임 이미지 고정

기본 스택이 실행하는 레지스트리 이미지는 `deploy/runtime-images.json`에
런타임 역할별 항목 하나씩으로 고정되어 있습니다.

- `openbao` — `docker.io/openbao/openbao`, 태그 `2.7.2`: OpenBao 서버와
  `init`이 생성하는 `openbao-agent-stepca` / `openbao-agent-responder`
  사이드카.
- `postgres` — `docker.io/library/postgres`, 태그 `18.6`: step-ca의
  데이터베이스.
- `step-ca` — `docker.io/smallstep/step-ca`, 태그 `0.30.2`: CA 서버, 그리고
  init·TLS·회전·소유권 헬퍼 컨테이너.

각 항목에는 SemVer 비교 버전(PostgreSQL의 `18.6` 태그는 `18.6.0`), 승인된
레지스트리 인덱스 다이제스트, 지원 플랫폼도 기록되어 있습니다. 고정값은
Compose 값이 아니라 이 파일에 있습니다.

- 릴리스 준비 단계는 각 이미지를 릴리스 플랫폼용으로 다이제스트로
  받고(`docker pull --platform linux/amd64 <repository>@<digest>`),
  Compose 기본값과 헬퍼 컨테이너가 가리키는 조회 태그
  (`openbao/openbao:2.7.2`, `postgres:18.6`, `smallstep/step-ca:0.30.2`)를
  붙인 뒤, 그 태그로 아카이브를 저장합니다.
- 오프라인 설치는 아카이브가 복원한 태그를 그대로 실행합니다. 이미지
  변수는 설정하지 않거나 그 태그로 설정하세요. 오프라인 설치에서
  `BOOTROOT_STEP_CA_IMAGE`나 다른 이미지 변수에 `@sha256:` 참조를 넣지
  마세요. `docker save` / `docker load`는 레지스트리 다이제스트가
  RepoDigest로 남는다고 보장하지 않으므로, 그 참조가 로드된 이미지로
  해석되지 않을 수 있습니다. 이 흐름 밖의 온라인 Docker 사용에서는
  다이제스트 참조를 그대로 써도 됩니다.
- 이 조회 태그는 현재의 이름입니다. bootler 릴리스 도구는 이후 오프라인
  이미지 참조를 제품별 별칭
  (`runtime.invalid/<namespace>/<component>/<dependency>:cfg-<full-config-hash>`)
  으로 정규화할 예정입니다. bootroot는 아직 그 전환을 구현하지 않았으며,
  OpenBao Agent와 step-ca 헬퍼 이미지는 여전히 위의 고정 조회 태그입니다.

이 선언은 기본 운영 스택만 다룹니다. 모니터링 서비스(`lan`, `public`
프로필 뒤의 `prometheus`, `grafana`, `grafana-public`)는 범위 밖이며 그
이미지는 선언하지 않습니다. 모니터링을 배포하려면 별도의 제품 결정과
선언이 필요합니다. HTTP-01 응답기 이미지는 받아 오는 것이 아니라
bootroot가 빌드하고, 응답기 Dockerfile의 `rust`, `debian` 베이스는 빌드
입력이므로 어느 것도 선언하지 않습니다. 초기 고정값은 `linux/amd64`만
지원합니다. arm64를 명시적으로 선택하고 근거를 갖추고 테스트하기
전까지 `aarch64` 릴리스는 막혀 있습니다.

소스가 선언과 맞는지는 두 명령이 검사하며, 어느 검사도 레지스트리를 읽지
않습니다.

`scripts/validate-runtime-images.sh`는 선언과 Compose 소스를 검사합니다.

- 선언의 schema-1 형식: 필드, 다이제스트, SemVer 버전, 플랫폼.
- `docker-compose.yml`과 `docker-compose.deploy.yml` 양쪽에 걸친 포괄성과
  일관성: 선언된 역할을 실행하는 모든 기본 서비스가 선언된 저장소와 태그를
  가리키고, 선언되지 않은 역할이 실행되지 않으며, 선언된 역할 중 실행되지
  않는 것이 없어야 합니다. 선언된 역할을 실행하는 서비스는 이미지를
  빌드하지 않고 받아 와야 하며, `linux/amd64`가 아닌 플랫폼을 요청해서는
  안 됩니다.
- 환경 격리: 각 Compose 파일을 명시적인 env 파일과 정리된 환경에서
  렌더링하므로, 체크아웃의 `.env`나 호출자 환경의 이미지·프로필 변수가
  소스 기본값을 대신하지 못합니다.
- 프로필과 서비스 분류: 모니터링 서비스는 `lan`, `public` 프로필 뒤에
  머물러야 하고, HTTP-01 응답기는 제품이 빌드하는 저장소 이름을 유지해야
  하며, 이들도 선언된 역할도 아닌 서비스나 알 수 없는 프로필을 쓰는
  서비스는 검사를 실패시킵니다.
- CI 워크플로가 실제 데몬 TLS 테스트를 위해 미리 받는 OpenBao 이미지는
  선언된 이미지여야 합니다.

Rust 소스 속 이미지 참조는 이 스크립트가 검사하지 않습니다. `cargo test`로
실행되는 Rust 테스트가 같은 선언을 읽어 검사합니다.
`OPENBAO_AGENT_IMAGE`와 `init`이 생성하는 Compose 오버라이드 속 각 OpenBao
Agent 사이드카의 `image:`, `STEP_CA_HELPER_IMAGE`와 운영 코드의 step-ca
헬퍼 호출이 Docker에 넘기는 argv 속 이미지(CA 초기화, HTTP-01 관리자 TLS
발급, CA 키 재생성, step-ca 비밀번호 회전), 그리고 통합 테스트가 실행하는
PostgreSQL·OpenBao 이미지 상수와 `bootroot rotate` 바이너리의 step-ca
비밀번호 헬퍼 호출이 넘기는 이미지가 그 대상입니다. 이 테스트들은 저장소와
태그만 비교합니다.

고정값을 바꾸는 것 — 새 태그든, 같은 태그의 새 다이제스트든 — 은 소스
변경입니다. 새 커밋에서 `deploy/runtime-images.json`을 수정하고, 태그가
바뀌면 Compose 기본값과 코드 참조도 함께 수정합니다. 제품 릴리스를 위한
고정값 승인은 별도의 관문입니다. 제품 담당자가 정확한 이미지로 호환성
테스트(PostgreSQL 프로비저닝, step-ca 발급·갱신·DB 회전, OpenBao 서버와
Agent 템플릿 렌더링 및 자격 증명 회전)를 거친 뒤 정확한 bootroot 리비전과
고정값을 승인합니다. 이미지를 받아 오는 데 성공했거나, 버전이 맞거나,
스키마 검사를 통과했다고 해서 그 승인이 되는 것은 아닙니다.

## bootroot init

OpenBao 초기화/언실/정책/AppRole 구성, step-ca 초기화, 시크릿 등록을 수행합니다.

### 입력

입력 우선순위는 **CLI 옵션 > 환경 변수 > 프롬프트/기본값**입니다.

- `--openbao-url`: OpenBao API URL (기본값 `http://localhost:8200`)
- `--openbao-allow-classical-key-exchange`: `<secrets_dir>/certs/`에 로컬
  CA 번들이 없고 OS 신뢰 저장소로 검증하는 HTTPS OpenBao 연결에 라이브러리
  기본값(X25519MLKEM768 우선, 이후 고전 그룹)과 TLS 1.2 이상을 허용합니다.
  번들이 있으면 항상 TLS 1.3과 X25519MLKEM768을 사용하며, HTTP에도 효과가
  없습니다. `init`을 다시 실행할 때도 기본값은 `false`이며, 이후 명령에서
  사용하도록 이 플래그 값을 `state.json`에 기록합니다.
- `--kv-mount`: OpenBao KV v2 마운트 경로 (기본값 `secret`)
- `--secrets-dir`: 시크릿 디렉터리 (기본값 `secrets`)
- `--compose-file`: infra 상태 점검용 compose 파일 (기본값 `docker-compose.yml`)
- `--enable <feature,...>`: 선택 기능 활성화(쉼표 구분).
  값: `auto-generate`, `show-secrets`, `db-provision`, `db-check`
- `--skip <phase,...>`: 선택 단계 건너뛰기(쉼표 구분).
  값: `responder-check`
- `--summary-json`: init 요약을 머신 파싱용 JSON 파일로 저장
  (민감 필드 포함 가능: 예 `root_token`). OpenBao 작업을 시작하기
  전에 경로를 사전 점검합니다. 경로가 디렉터리이거나, 기존 파일이
  쓰기 불가/그룹·기타 권한 노출 상태이거나, 부모 디렉터리가
  생성·쓰기 불가인 경우 init은 어떤 작업도 시작하지 않고
  중단됩니다. 이는 init이 OpenBao 초기화를 마친 뒤에야 요약 파일
  쓰기가 실패해 새로 발행된 root token과 unseal key가 어디에도
  남지 않는 부분 초기화 함정을 방지합니다.
- `--root-token`: OpenBao root token (환경 변수: `OPENBAO_ROOT_TOKEN`).
  기본 실행에서는 필수입니다. preview 모드(`--print-only`/`--dry-run`)에서는
  선택이며, trust 프리뷰를 보려면 지정해야 합니다.
  현재 실행에서 OpenBao를 신규 초기화하는 경우에는 별도 수동 입력 없이
  생성된 토큰을 내부 흐름에서 사용합니다. 반대로 이미 초기화된 OpenBao에
  대해 재실행할 때는 `--root-token`/환경 변수/프롬프트로 토큰을 제공해야
  합니다. `bootroot`는 root token 영구 저장소를 별도로 관리하지 않습니다.
- `--unseal-key`: OpenBao unseal key (반복 가능, 환경 변수: `OPENBAO_UNSEAL_KEYS`)
  같은 옵션을 여러 번 전달할 수 있습니다
  (예: `--unseal-key k1 --unseal-key k2 --unseal-key k3`).
  환경 변수는 쉼표 구분 목록으로 전달합니다
  (예: `OPENBAO_UNSEAL_KEYS="k1,k2,k3"`).
- `--openbao-unseal-from-file`: 파일에서 OpenBao 언실 키 읽기
  (dev/test 전용, 환경 변수: `OPENBAO_UNSEAL_FILE`)
- `--stepca-password`: step-ca 키 암호 값 (저장 위치: `secrets/password.txt`,
  환경 변수: `STEPCA_PASSWORD`)
- `--db-dsn`: step-ca용 PostgreSQL DSN. `init`은 호스트 `postgres`, 포트
  `5432`,
  `sslmode=verify-full&sslrootcert=/home/step/certs/root_ca.crt`로 바꿔
  저장하며, DSN에 있던 `sslmode`와 `sslrootcert`는 대체됩니다
- `--db-admin-dsn`: PostgreSQL 관리자 DSN (환경 변수: `BOOTROOT_DB_ADMIN_DSN`)
- `--db-user`: step-ca용 PostgreSQL 계정 (환경 변수: `BOOTROOT_DB_USER`)
- `--db-password`: step-ca용 PostgreSQL 비밀번호 (환경 변수: `BOOTROOT_DB_PASSWORD`)
- `--db-name`: step-ca용 PostgreSQL DB 이름 (환경 변수: `BOOTROOT_DB_NAME`)
- `--db-timeout-secs`: DB 연결 타임아웃(초, 기본값 `2`)
- `--http-hmac`: HTTP-01 responder HMAC (환경 변수: `HTTP01_HMAC`)
- `--responder-url`: HTTP-01 responder 관리자 URL (선택, 환경 변수: `HTTP01_RESPONDER_URL`)
- `--responder-timeout-secs`: responder에 보내는 *요청 하나*가 허용되는
  최대 시간(초, 기본값 `5`)
- `--responder-ready-timeout-secs`: responder가 응답을 시작할 때까지
  `init`이 기다리는 시간(초, 기본값 `60`). responder 점검은 연결이
  거부되는 동안(컨테이너가 아직 관리자 포트를 바인딩하지 못한 상태)
  500 ms 간격으로 등록 요청을 재시도합니다. 이 경우
  `--responder-timeout-secs`를 늘려도 소용이 없습니다. 거부된 연결은
  요청 타임아웃을 기다리지 않고 즉시 실패하기 때문입니다. 반대로
  responder가 *응답*하면서 실패 상태 코드를 반환하면 이 예산을 쓰지 않고
  즉시 실패합니다. 기동이 느린 것이 아니라 responder URL이나 HMAC이
  잘못된 것이기 때문입니다. 이 예산은 재시도 사이의 간격만이 아니라 대기
  전체를 제한합니다. 예산이 만료되는 순간 아직 진행 중이던 요청은 중단되므로,
  `--responder-timeout-secs`를 이 값보다 크게 설정해도 `init`이 이 값보다
  오래 기다리지는 않습니다.
- `--stepca-provisioner`: step-ca ACME provisioner 이름 (기본값 `acme`)
- `--cert-duration`: `ca.json` / `ca.json.ctmpl`에서
  `--stepca-provisioner`가 가리키는 ACME provisioner에 삽입되는
  `defaultTLSCertDuration` 값 (기본값 `24h`, step-ca의 기본값과
  동일). 값은 `ca.json.ctmpl`에 리터럴로 저장되어 OpenBao Agent 렌더
  주기를 거쳐도 유지됩니다. 데몬의 `renew_before`(기본값 `16h`)보다
  엄격히 커야 하며, 그렇지 않으면 새로 발급된 모든 인증서가 즉시 갱신
  대상으로 표시되어 init이 검증 단계에서 실패합니다. 초기화 이후 이 값을
  변경하려면 `bootroot ca update --cert-duration <값>` 실행 후
  `bootroot ca restart`를 실행하세요.
- `--secret-id-ttl`: 초기화 중 생성되는 AppRole 역할의 역할 수준
  `secret_id` TTL (기본값 `24h`). 계획된 회전 주기의 최소 2배 이상으로
  설정하여 누락된 실행이 자격증명을 만료시키지 않도록 하세요. `24h`는
  보안 보수적 기본값이며, 운영 여유가 노출 최소화보다 중요할 때 `48h`
  이상을 사용하세요. `48h` 초과 시 경고를 출력하고, `168h` 초과 시
  거부합니다. 회전 주기 안내가 항상 stderr에 출력됩니다.
  이 값은 `state.json`에 기록되며, 이후 `bootroot service add`가 생성하는
  서비스 AppRole에도 적용됩니다(registrar로 발급된 역할은 대신
  `[registrar] role_secret_id_ttl`을 사용합니다).
  서비스별 오버라이드는 이후
  `bootroot service add --secret-id-ttl` 또는
  `bootroot service update --secret-id-ttl`로 설정할 수 있습니다.
  [운영 > SecretID TTL과 회전 주기](operations.md#secretid-ttl과-회전-주기)를
  참고하세요.
- `--rotate-bound-cidrs`: 두 rotate AppRole 자격증명
  (`bootroot-runtime-rotate-role`, `bootroot-infra-rotate-role`)을
  바인딩할 CIDR 범위 (반복 가능, 예:
  `--rotate-bound-cidrs 10.0.0.5/32`). `state.json`에 기록되어 자체
  발급되는 모든 rotate `secret_id`에 다시 적용됩니다. OpenBao가 컨트롤
  플레인 호스트에 대해 보는 소스 IP를 지정하세요 — 배포 모드에 따라
  달라지므로 bootroot는 자동 유추하지 않습니다. 생략하면 바인딩이
  없습니다(옵트인). 호스트 경계 통제이며 프로세스 격리가 아닙니다.
  [운영 > rotate 자격증명 자체의 secret_id (자체 재발급)](operations.md#rotate-자격증명-자체의-secret_id-자체-재발급)을
  참고하세요.
- `--eab-kid`, `--eab-hmac`: 수동 EAB 입력
  (환경 변수: `EAB_KID`, `EAB_HMAC`). 두 값이 모두 제공되면 init이
  값을 검증한 뒤(`kid`는 비어 있지 않아야 하고, `hmac`은 base64url로
  최소 16바이트 디코드 가능해야 함) ACME `newAccount` 요청에
  전달합니다. 번들된 OSS step-ca는 EAB를 지원하지 않으므로, 상용
  Smallstep Certificate Manager 등 EAB 지원 CA를 사용할 때만
  필요합니다. 대화형 EAB 프롬프트는 검증 실패 시 재입력을 요청하며,
  과거처럼 `y` 같은 한 글자 값을 그대로 받지 않습니다(#588 §3a).
- `--no-eab`: EAB 프롬프트를 생략하고 EAB 자격증명을 KV에 기록하지
  않습니다. `--eab-kid`/`--eab-hmac`과 함께 사용할 수 없습니다.
  OSS step-ca 및 EAB를 사용하지 않는 CI 흐름에 권장됩니다(#588 §3b).
- `--save-unseal-keys`: "Save unseal keys to file?" 프롬프트를
  건너뛰고 새로 생성된 unseal 키를
  `<secrets_dir>/openbao/unseal-keys.txt`에 모드 `0600`으로
  저장합니다. 프롬프트에 `y`를 입력한 것과 동등합니다.
  `--no-save-unseal-keys`와 함께 사용할 수 없습니다(#603).
- `--no-save-unseal-keys`: "Save unseal keys to file?" 프롬프트를
  건너뛰고 키를 위 경로에 저장하지 않습니다. 새로 생성된 키가
  0600 요약 파일에 포착되도록 `--summary-json <path>`가 함께
  필요합니다. 그렇지 않으면 키가 손실되어 다음 OpenBao 재시작이
  실패합니다. 이 플래그에서는 운영자가 저장을 거부했을 때 키를
  stdout으로 평문 출력하는 경로도 함께 억제되어(요약 JSON에
  이미 들어 있고, CI 로그로 유출될 위험을 차단) 출력되지 않습니다.
  `--save-unseal-keys`와 함께 사용할 수 없습니다(#603).
- `--overwrite-password`: "Overwrite password.txt?" 프롬프트를 건너뛰고
  파일을 덮어씁니다. 프롬프트에 `y`를 입력한 것과 동등합니다.
  `<secrets_dir>/password.txt`가 없으면 아무 일도 하지 않습니다(#735).
- `--overwrite-ca-json`: "Overwrite ca.json?" 프롬프트를 건너뛰고
  파일을 덮어씁니다. 프롬프트에 `y`를 입력한 것과 동등합니다.
  `<secrets_dir>/config/ca.json`이 없으면 아무 일도 하지
  않습니다(#735).
- `--overwrite-state`: "Overwrite state.json?" 프롬프트를 건너뛰고
  파일을 덮어씁니다. 프롬프트에 `y`를 입력한 것과 동등합니다.
  `state.json`이 없으면 아무 일도 하지 않습니다. 자동화된 설치에
  필요합니다: `infra install --stepca-bind`/`--openbao-bind`가 바인드
  의도를 기록하려고 `state.json`을 직접 쓰므로, `init`이 묻는 파일은
  같은 실행이 몇 초 전에 기록한 그 의도입니다. 대신 파일을 지우면
  `init`이 step-ca 인증서 SAN을 유도하는 근거인 의도가 사라집니다
  (#735).
- `--confirm-db-provision`: "Provision PostgreSQL role/database?"
  프롬프트를 건너뛰고 프로비저닝을 진행합니다. 프롬프트에 `y`를 입력한
  것과 동등합니다. 이 플래그가 기능을 켜지는 않으므로
  `--enable db-provision`을 함께 주지 않으면 아무 일도 하지
  않습니다(#735).
- `--agent-config <path>`: 운영자의 `bootroot-agent` 설정 파일입니다.
  `init`이 내부 자격 증명 디렉터리에 생성하는 bootroot 내부용
  `agent.toml`이 아닙니다. `init`은 이 파일에서 정확히 두 테이블만
  읽습니다. 공용 감사 저장소 위치의 유일한 정의인 `audit_store_dir`을
  위한 `[registrar]`와, `state.json`의 `registrar_endpoint.enabled`와
  교차 확인할 `enabled` 값을 위한 `[registrar_endpoint]`입니다. 두 값이
  다르면 하드 오류이며 아무것도 생성·렌더링·삭제되지 않습니다.
  `state.json`이 레지스트라 엔드포인트를 활성으로 기록한 실행에서는 두
  테이블이 엔드포인트 데몬의 설정이기도 합니다. `init`은 먼저 두 테이블이
  활성화된 엔드포인트의 모든 요구 조건 — `[registrar] state_file`,
  `agent_server`, `agent_responder_url`, 네 개의 `[registrar_endpoint]`
  material 경로, 그리고 각 값의 자체 규칙 — 을 만족하는지 검사하여, 빠졌거나
  잘못된 키를 이름으로 지목해 아무것도 생성·렌더링·삭제하기 전에 거부합니다.
  그다음 두 테이블을 같은 키와 값 그대로, 엔드포인트 데몬이 실행되는 설정인
  `registrar-internal/agent.toml`에 렌더링합니다. 파일의 나머지 내용은
  복사하지 않으며, 술어가 비활성이거나 없으면 아무것도 렌더링하지 않습니다.
  각 실행은 자신의 `--agent-config`에서 두 테이블을 가져오며, 이미 초기화된
  호스트에서 `init`을 다시 실행하는 것은 두 테이블을 바꾸는 방법이
  아닙니다. `state.json`이 레지스트라 엔드포인트를 활성으로 기록한 실행과,
  렌더링된 audit compose 오버라이드가 디스크에 있는 실행에서는 **필수**
  이므로 데몬의 설정 파일이 먼저 존재해야 합니다. 저장소를 프로비저닝할
  실행은 root여야 합니다. 권한 없는 실행은 아무것도 생성하거나
  렌더링하기 전에 거부되는데, 그러지 않으면 저장소가 실행한 사용자 소유로
  만들어져 다음 root 실행이 다른 소유자의 것이라며 거부하기 때문입니다.
  [공용 감사 저장소](operations.md#공용-감사-저장소)를 참고하세요.

위 네 플래그는 서로 독립적입니다. 각 플래그는 자기 프롬프트만
억제하며 다른 플래그를 함의하지 않고, 플래그가 없으면 프롬프트는
종전대로 동작합니다(빈 입력이나 `y`가 아닌 답은 여전히 실행을
취소합니다). `--reinit-mode`는 지금처럼 네 프롬프트를 단독으로
억제하므로 `reinit --yes`는 계속 비대화형입니다. 해당하는 플래그를
지정하면 `init`은 stdin이 닫힌 상태에서도 사전 확인 단계를 통과합니다.
같은 실행의 다른 프롬프트에는 각자의 플래그가 여전히 필요합니다
(`--no-eab` 또는 `--eab-kid`/`--eab-hmac`, `--save-unseal-keys` 또는
`--no-save-unseal-keys`, OpenBao 상태에 따라
`--root-token`/`--unseal-key`).

읽을 입력이 남아 있지 않은 상태에서 프롬프트에 도달하면(stdin이
닫혔거나 파이프로 넘긴 답변이 모자란 경우) 그 프롬프트는 답변으로
처리되지 않고 `no input available (stdin reached EOF / not a
terminal)` 오류로 실행이 중단됩니다. Enter 입력은 그대로입니다. 빈
줄은 여전히 빈 답변이거나 제시된 기본값이거나 `n`입니다. 따라서
파이프로 `init`을 구동하는 스크립트는 실행이 도달하는 프롬프트마다
답변을 하나씩 공급하거나 해당 프롬프트를 억제하는 플래그를 지정해야
합니다. 예외는 "Save unseal keys to file for automatic unseal?"
프롬프트 하나로, 이 지점에서 입력이 떨어지면 실행이 실패하기 전에
새로 생성된 unseal key를 평문으로 출력합니다. 부분 초기화가 키를
어디에도 남기지 않는 상황을 막기 위해서입니다.

이전 `init`이 중간에 실패하고 롤백되었다면 OpenBao는 볼륨에 초기화된
상태로 남아 있는 반면 bootroot에는 사용 가능한 root token이 없을 수
있습니다. `init`은 시작 시 이 상태를 감지하고 불투명한
`403 permission denied`를 노출하는 대신 세 가지 복구 경로
(`--root-token`/`OPENBAO_ROOT_TOKEN` 재공급, `bootroot clean
--openbao-only` 실행, 운영자 수동 조치)를 명시한 진단 메시지를
출력합니다(#588 §5a).

`init`이 런타임 DB 역할/데이터베이스를 프로비저닝(`db-provision` 기능
활성화)할 때, 대상 DB의 `public` 스키마에 `CREATE, USAGE` 권한을
런타임 역할에 부여하고 사용된 admin DSN을 고권한 OpenBao KV 경로
(`bootroot/stepca/db_admin`)에 저장합니다. `bootroot rotate db`는
이 경로에서 admin DSN을 읽어 들이므로 매 회전 시
`--db-admin-dsn`을 전달할 필요가 없습니다. 이 KV 경로는 운영자/root
토큰만 읽을 수 있으며, 런타임 AppRole 정책에서는 의도적으로
제외됩니다. `init`의 부트스트랩 후 `.env` 비밀번호 회전이 실행되면
admin 사용자가 회전 대상 런타임 사용자와 같은 경우(번들된 동일 역할
토폴로지) 저장된 admin DSN이 새 비밀번호로 다시 기록됩니다. 또한
이 회전은 호스트 측 Postgres 포트를 compose 디렉터리의
`.env` / 프로세스 환경에서 결정합니다(Docker Compose가
`${POSTGRES_HOST_PORT:-5433}` 매핑에 사용하는 우선순위와 동일)
이로써 새 5433 기본값으로 인해 회전이 조용히 건너뛰어지는 일이
없습니다. `--db-admin-dsn`이 지정되지 않은 경우 compose `.env`의
`POSTGRES_USER`/`POSTGRES_PASSWORD`로부터 자동 구성되는 admin DSN
역시 동일한 `${POSTGRES_HOST_PORT:-5433}` 우선순위를 따르며, 호스트
기본값은 compose 내부 호스트인 `postgres`가 아닌 `127.0.0.1`로
설정됩니다(`provision_db_sync`는 호스트 측에서 실행되므로 게시된
포트를 통해 접근해야 합니다). `POSTGRES_HOST` / `POSTGRES_PORT`는
운영자가 지정한 토폴로지를 위한 명시적 오버라이드로 유지됩니다
(#588 §1, §2).

DB 단계는 `step ca init` 뒤에 실행됩니다. PostgreSQL이 제공하는 인증서가
그 뒤에야 만들어지기 때문입니다. PostgreSQL을 다시 생성한 뒤 `init`은
PostgreSQL이 TLS 연결을 받을 때까지 최대 60초 기다립니다.
`db-provision`에서는 프로비저닝 관리자 DSN으로, 그 밖에는 저장할 DSN을
게시된 포트로 바꿔 연결하며, 서버가 아직 서비스하지 않는 동안(TLS
핸드셰이크 전에 연결이 거부·재설정·종료되거나 PostgreSQL이 시작 중인
경우)에만 다시 시도합니다. 인증서 검증 오류, 거부된 핸드셰이크, 인증
오류는 대기를 즉시 끝내고 PostgreSQL을 명시하며 `init`을 실패시킵니다.
이어서 `db-provision`이 프로비저닝하고 `db-check`가 저장할 DSN으로 게시된
포트에 연결합니다. 이 모두가 성공한 뒤에야 `init`이
`bootroot/stepca/db`와(`db-provision`일 때) `bootroot/stepca/db_admin`을
기록하므로, 이를 통과하지 못한 DSN은 OpenBao에 들어가지 않습니다. 실패한
`init`은 PostgreSQL 변경을 되돌리지 않으며, `init`을 다시 실행하면
완료됩니다.

DB DSN host 처리 규칙:

- `localhost`, `127.0.0.1`, `::1` 입력은 init 시 내부적으로
  `postgres`로 정규화됩니다.
- `db.internal` 같은 원격 호스트는 step-ca 컨테이너 런타임에서 접근할 수
  없어 init이 실패합니다.

### 대화형 동작

- 누락된 필수 입력을 프롬프트로 받습니다.
- 입력값은 빈 값 여부, 허용된 enum 값인지, 경로/상위 디렉터리가
  유효한지 확인합니다.
- `password.txt`, `ca.json`, `state.json` 덮어쓰기 전 확인합니다.
- 실행 전 계획 요약, 실행 후 최종 요약을 출력합니다.

### 출력

- `openbao_allow_classical_key_exchange`를 `state.json`에 기록합니다. 플래그가
  있으면 `true`, 없으면 `false`(JSON에서 생략)이며 `init`을 다시 실행해
  기록된 값을 바꿉니다.

- OpenBao 초기화/언실 결과, AppRole 생성 결과 요약
- `password.txt`, `secrets/config/ca.json` 갱신 결과
- step-ca 초기화 여부, responder 체크 결과
- DB 연결 점검 결과(옵션 사용 시)
- DB host 해석 결과(`from -> to`)
- EAB 등록 여부
- step-ca/responder용 OpenBao Agent compose override 자동 적용
- `<compose-dir>/postgres/tls/`의 PostgreSQL 서버 인증서: compose 파일이
  `postgres` 서비스를 선언하면 매 실행마다 발급되고 `state.json` →
  `infra_certs`에 `postgres`로 기록됩니다. `server.crt`(모드 `0644`)는 이름이
  `postgres` 하나뿐인 1년 유효 leaf 뒤에 이를 서명한 중간 CA가 이어지고,
  `server.key`는 PostgreSQL 이미지의 `postgres` 유저인 `999:0` 소유에 모드
  `0600`입니다. `infra install --postgres-user`가
  `BOOTROOT_POSTGRES_USER`를 기록했다면 `<uid>:0` 소유입니다
- 그 인증서와 함께 `<compose-dir>/postgres/pg_hba.conf`(모드 `0644`)와
  compose 오버라이드 `compose-overrides/docker-compose.postgres-tls.yml`을
  매 실행마다 작성합니다. PostgreSQL은 이 파일들로 다시 생성되며(`up -d
  --no-deps --force-recreate postgres`), 이후 TCP 연결은
  X25519MLKEM768을 쓰는 TLS 1.3과 `scram-sha-256` 인증으로만 받습니다
- compose 파일이 `postgres`를 선언하지 않으면 PostgreSQL 관련 항목은 아무것도
  발급하거나 작성하지 않고, 이전 실행이 기록한 `postgres` 항목은
  `state.json` → `infra_certs`에서 제거합니다. 따라서 `rotate infra-cert`와
  `rotate ca-key`는 더 이상 이 인증서를 갱신하거나 그 컨테이너에 시그널을
  보내지 않습니다. 이미 `<compose-dir>/postgres/` 아래에 있는 파일과
  `compose-overrides/`의 오버라이드는 `bootroot clean`이 제거할 때까지
  디스크에 남습니다
- 다음 단계 안내
- `--summary-json` 지정 시 자동화용 init 요약 JSON 파일 생성

### step-ca/responder용 OpenBao Agent 초기 인증 준비

현재 기본 토폴로지에서는 step-ca가 설치된 머신에서 OpenBao, step-ca,
responder가 함께 동작하며 로컬 `secrets` 디렉터리를 공유합니다.

이 기본 토폴로지에서는 `bootroot init`이 step-ca/responder용 OpenBao Agent의
초기 인증 준비를 자동으로 처리합니다. 핵심 작업은 다음과 같습니다.

- `bootroot-stepca`, `bootroot-responder`는 OpenBao AppRole 이름이며,
  `role_id`는 각 AppRole에 대해 OpenBao가 부여하는 별도 식별자
- 각 AppRole에 대해 OpenBao가 `role_id`/`secret_id`를 발급
- 발급된 `role_id`/`secret_id`를 OpenBao Agent가 읽을 파일로 저장
- OpenBao Agent 설정(`agent.hcl`)의 `role_id_file_path`/
  `secret_id_file_path`에 해당 파일 경로를 반영
- 기본 `docker-compose.yml` 위에 추가 설정 파일을 compose override로
  덮어 적용해 step-ca/responder용 OpenBao Agent 서비스/설정을 활성화하고
  에이전트 시작

이 구조는 step-ca/responder 프로세스가 OpenBao Agent를 직접 실행하는 방식이
아니라, 전용 OpenBao Agent 인스턴스를 별도로 구동하는 방식이며, 기본 compose
토폴로지에서는 이 전용 인스턴스를 별도 컨테이너
(`openbao-agent-stepca`, `openbao-agent-responder`)로 실행합니다. 즉,
step-ca/responder와 같은 compose 스택에서 옆에 붙어 동작하는 사이드카
성격의 전용 에이전트 컨테이너입니다.

생성되는 인증 파일 경로(`role_id`/`secret_id`):

- step-ca:
  `secrets/openbao/stepca/role_id`,
  `secrets/openbao/stepca/secret_id`
- responder:
  `secrets/openbao/responder/role_id`,
  `secrets/openbao/responder/secret_id`

보안 전제:

- 시크릿 디렉터리 권한: `0700`
- 시크릿 파일(`role_id`/`secret_id` 및 렌더 결과) 권한: `0600`
- step-ca가 설치된 머신 기준 로컬 신뢰 경계 전제

OpenBao와 step-ca/responder가 서로 다른 머신에 배치되면, 이 섹션에서 전제한
로컬 `secrets` 디렉터리 공유(파일 기반 시크릿 전달) 모델이 성립하지 않습니다.
이 경우 AppRole 자격증명 전달과 에이전트 기동을 위한 별도 원격 초기 인증 준비
절차가 필요하며, 해당 토폴로지는 `bootroot` CLI 자동화 범위에 포함되지
않습니다.

### 비루프백 바인드의 OpenBao TLS 전환

`state.json`에 비루프백 OpenBao 바인드 의도가 기록되어 있으면
(`infra install --openbao-bind`이 기록), `init`은 실행 마지막에 OpenBao
리스너를 평문에서 TLS로 전환합니다. 리스너 인증서를 발급하고
`openbao/openbao.hcl`을 다시 쓴 뒤 다음을 수행합니다.

1. OpenBao 컨테이너를 무조건 재생성합니다. `openbao.hcl`은 바인드 마운트
   파일이라 Compose가 내용을 해시하지 않으므로, 강제 재생성이 없으면
   `openbao-exposed` 오버라이드가 이미 적용된 경우 프로세스가 이전 설정
   그대로 평문을 계속 서비스합니다.
2. 기록 예정인 URL에서 실제 리스너가 TLS로 OpenBao API 요청에 응답하는지
   로컬 step-ca 신뢰 번들로 검증합니다.
3. 재생성으로 다시 봉인된 볼트를 언실합니다.
4. 그 다음에야 `state.json`에 `https://` URL을 기록하고 두 개의 infra
   OpenBao Agent 컨테이너를 기동합니다.

컨테이너가 재생성되므로 `init`에는 언실 키가 필요합니다. 다음 순서로
정확히 한 곳에서만 키를 가져오며, 해당 소스가 **없을 때만** 다음으로
넘어갑니다.

1. 이번 실행이 이미 보유한 키(신규 설치, `--unseal-key`, 부트스트랩 언실
   프롬프트로 입력한 키)
2. `--openbao-unseal-from-file <경로>`
3. `secrets/openbao/unseal-keys.txt` (`init --save-unseal-keys` 또는
   `bootroot openbao save-unseal-keys`가 기록)
4. stdin이 터미널일 때의 대화형 입력

존재하지만 사용할 수 없는 소스(읽기 실패, 빈 파일, 적용해도 봉인이 풀리지
않는 키)는 다음 소스로 넘어가지 않고 해당 소스를 명시한 오류로 실패합니다.
사용할 수 있는 소스가 하나도 없으면 `init`은 컨테이너를 재생성하기 **전에**
실패하므로 실행 중인 OpenBao는 그대로 유지됩니다.

리스너의 인증서와 키는 `<compose-dir>/openbao/tls/server.{crt,key}`에
기록됩니다. `infra install --openbao-user`가 없으면 둘 다 `0644`이므로
이미지의 `openbao` 사용자가 읽을 수 있습니다. 옵션이 있으면
`openbao/tls`는 `0755`, `server.crt`는 `0644`가 되고, `server.key`는 그
디렉터리만 마운트해 `chown --no-dereference`를 실행하는 일회성 root
컨테이너가 `<uid>:0`, 모드 `0600`으로 넘깁니다. 이 경우 `init`은 키를
읽지 않고 소유자와 모드를 확인합니다.

### 실패 조건

다음 조건이면 실패로 판정합니다.

- infra 컨테이너가 비정상인 경우
- OpenBao 초기화/언실/인증 실패
- responder 체크 실패(옵션 사용 시)
- step-ca 초기화 실패
- 비루프백 바인드의 OpenBao TLS 전환 실패: 사용할 수 있는 언실 키 소스
  없음, 사용할 수 없는 키 소스, 기록 대상 URL에서 TLS로 응답하지 않는
  리스너, 언실되지 않은 볼트

### 예시

```bash
bootroot init --enable auto-generate --responder-url http://localhost:8080
```

## bootroot status

infra 상태(컨테이너 포함)와 OpenBao KV/AppRole 상태를 점검합니다.

### 입력

- `--compose-file`: compose 파일 경로 (기본값 `docker-compose.yml`)
- `--openbao-url`: OpenBao URL (기본값 `http://localhost:8200`)
- `--openbao-allow-classical-key-exchange`: `<secrets_dir>/certs/`에 로컬
  CA 번들이 없고 OS 신뢰 저장소로 검증하는 HTTPS OpenBao 연결에 라이브러리
  기본값(X25519MLKEM768 우선, 이후 고전 그룹)과 TLS 1.2 이상을 허용합니다.
  번들이 있으면 항상 TLS 1.3과 X25519MLKEM768을 사용하며, HTTP에도 효과가
  없습니다. 기본값은 `false`이며 이후 명령은 `state.json`의 값을 따릅니다.
  `bootroot init`은 이 플래그 값을 이후 명령에서 사용하도록 기록합니다.
- `--kv-mount`: OpenBao KV v2 마운트 경로 (기본값 `secret`)
- `--root-token`: KV/AppRole 체크용 토큰
  (선택, 환경 변수: `OPENBAO_ROOT_TOKEN`)
  토큰을 주지 않으면 infra/컨테이너 상태 중심으로 점검하고, KV/AppRole
  상세 체크는 제한됩니다.
- `--agent-config`: 레지스트라 감사 저장소를 찾고 스캔하는 데 쓸 설정을 선택하는
  선택적 `bootroot-agent` 구성 파일입니다. 생략하면 `status`는 `agent.toml`이
  있으면 이를 사용하고, 없으면 문서화된 기본 저장소 위치를 스캔합니다.

### 출력

- 컨테이너 상태 요약
- OpenBao/ KV 상태 요약
- 마지막 AppRole `secret_id` 회전 성공 시각(`state.json`에 기록된
  경우), 그리고 그 타임스탬프가 rotate 역할 `secret_id` TTL의 절반보다
  오래되면(기본 `24h` → `12h` 초과 시) 데드맨 **경고** — 예약된 회전
  작업이 조용히 멈췄을 수 있습니다.
  [운영 > 데드맨 모니터링과 비상 복구](operations.md#데드맨-모니터링과-비상-복구)를
  참고하세요.
- 레지스트라 감사 저장소 상태: 짝 없는 intent, 잘못된 레코드 수, 보존 부족
  여부를 보고합니다. 이 섹션은 항상 표시하며, 없는 저장소는 구성되지 않음으로,
  스캔 실패는 경고로 표시합니다.

### 실패 조건

다음 조건이면 실패로 판정합니다.

- 컨테이너 미기동/비정상
- OpenBao 응답 불가
- 지정한 `--agent-config` 경로가 없는 경우

데드맨 경고는 명령을 실패로 만들지 않습니다. 조치가 필요한 정보성
출력입니다.

### 예시

```bash
bootroot status
```

## bootroot service add

새로운 서비스가 step-ca에서 인증서를 발급받을 수 있도록
온보딩 정보를 등록하고 OpenBao AppRole을 생성합니다. 이 명령을 실행하면
**`bootroot` CLI**가 아래 순서로 온보딩 자동화를 수행합니다.

### 1) 기본 자동 반영

- 서비스 메타데이터를 `state.json`에 등록
- 서비스 전용 OpenBao 정책/AppRole 생성, `role_id`/`secret_id` 발급
- `secrets/services/<registration_id>/role_id`, `secret_id` 파일 생성
- 결과 요약과 운영자용 스니펫 출력

### 2) 전달 모드(`--delivery-mode`)별 자동 반영

#### 2-1) `local-file`

- 사용 시점: 서비스가 OpenBao/PostgreSQL/step-ca/HTTP-01 responder가 설치된
  동일 머신에 추가될 때
- 자동 반영: `agent.toml`의 관리 대상 프로필 블록 갱신(없으면 추가),
  `--domain`에서 가져온 최상위 `domain`, OpenBao에 저장된 리스폰더 HMAC에서
  가져온 `[acme].http_responder_hmac`, 에이전트의 fast-poll 자체 인증
  루프를 활성화하는 `[openbao]` 섹션(`url`, `kv_mount`, `role_id_path`,
  `secret_id_path`, `ca_bundle_path`, 그리고 `agent.toml` 옆의 서비스별
  절대 경로 `state_path`, 예:
  `/etc/bootroot/bootroot-agent-state-<service>.json`), 서비스 `secret_id`
  옆의 `eab.json` 프로비저닝(KV에 EAB가 없으면 제거),
  `bootroot-http01` 컨테이너에 HTTP-01 DNS 별칭 자동 등록

#### 2-2) `remote-bootstrap`

- 사용 시점: 서비스가 OpenBao/PostgreSQL/step-ca/HTTP-01 responder가 설치된
  머신이 아닌 다른 머신에 추가될 때
- 자동 반영: 원격 반영용 OpenBao KV 번들
  (`secret_id`/`eab`/`responder_hmac`/`trust`) 기록, 원격 bootstrap
  아티팩트 생성
- 동작 의미: step-ca가 동작하는 머신의 `bootroot`가 기록한 설정/시크릿 묶음을
  원격 서비스 머신의 `bootroot-remote`가 pull해서 반영
- 아티팩트 의미: 원격 동기화 시작에 필요한 초기 입력/실행 정보를 담은 산출물

### 3) 명령 범위와 운영자 작업

- 이 명령은 새 서비스의 **인증서 발급/갱신 경로를 준비**하는 필수 단계입니다.
- `bootroot service add` 자체가 인증서를 발급하지는 않습니다.

운영자가 직접 해야 할 작업:

- `local-file`인 경우 `service add`가 출력한 실행 명령
  (`bootroot-agent --config <agent.toml> --eab-file <eab.json>` — 아래
  참고)으로 `bootroot-agent`를 호스트 데몬으로 기동/상시 운영하세요.
  `bootroot service add`가 같은 호스트에 trust 파일과 `[openbao]`
  fast-poll 섹션을 미리 준비하므로, 첫 managed `bootroot-agent`
  실행부터 검증 모드로 시작 가능합니다
- `remote-bootstrap`인 경우 생성된 `원격 실행 명령 템플릿`을 수정한 뒤
  서비스 머신에서 `bootroot-remote bootstrap`을 1회 실행하고
  `bootroot-agent`를 계속 실행하세요
- `bootroot verify` 또는 실제 서비스 실행으로 발급 경로 검증

두 모드 모두 서비스 호스트에는 서비스별 OpenBao Agent가 실행되지
않습니다: 에이전트가 스스로 인증하고 trust, `secret_id`, 리스폰더 HMAC,
EAB 회전을 fast-poll로 가져오므로 수동 재부트스트랩이나 `apply-secret-id`
없이 회전이 전파됩니다(`apply-secret-id`는 호스트의 `secret_id`가 아직
유효할 때만 동작합니다. [`secret_id`가 만료된 원격 호스트
복구](operations.md#recovering-a-remote-host-whose-secret_id-expired) 참고).

**EAB 회전이 적용되려면 `--eab-file`이 필수입니다.** 문서화된 실행 명령은
프로비저닝된 `eab.json` 경로를 `--eab-file`로 전달합니다. 없으면 KV의
EAB 갱신과 `rotate eab-clear`가 해당 에이전트에서 조용히 무시됩니다.

### 4) trust 자동 처리와 preview

기본 흐름에서 `bootroot init`를 정상 완료하면 OpenBao의
`secret/bootroot/ca`가 자동으로 준비되며, 기본 실행
(`--print-only`/`--dry-run` 없이 실행)의 `bootroot service add`가 trust
관련 값도 자동으로 처리합니다.

#### 4-1) 전달 모드별 trust 자동 처리

- `remote-bootstrap` 방식: 서비스 trust 상태를 서비스별 원격 bootstrap
  번들(`secret/.../services/<registration_id>/trust`)에 자동 기록하고, 원격 서비스
  머신의 `bootroot-remote bootstrap`이 첫 `bootroot-agent` 실행 전에
  trust 설정과 CA 번들을 반영합니다.
- `local-file` 방식: trust 설정(`trusted_ca_sha256`, `ca_bundle_path`)이
  `agent.toml`에 자동 병합되고, CA 번들 PEM이 로컬
  `ca_bundle_path`에 기록되며, 실행 중인 에이전트의 fast-poll 루프가
  이를 계속 동기화합니다.

#### 4-2) managed trust bootstrap(요약)

- 일반적인 managed onboarding 흐름에서는 두 delivery mode 모두 첫
  `bootroot-agent` 실행 전에 trust를 준비합니다.
- `local-file`: `bootroot service add`가 trust 설정과 `ca-bundle.pem`을
  로컬에 기록합니다.
- `remote-bootstrap`: `bootroot service add`가 OpenBao에 서비스 trust
  payload를 준비하고, `bootroot-remote bootstrap`이 원격 호스트에
  반영합니다.
- ACME 서버 검증을 건너뛰는 오버라이드는 없습니다. 첫 실행 전에 trust가
  준비돼 있어야 합니다. 자세한 규칙/운영 흐름은
  [설정 > 신뢰](configuration.md#신뢰) 섹션을 참고하세요.

#### 4-3) preview 모드(`--print-only`/`--dry-run`)

- 런타임 인증(root token 또는 AppRole)을 주면 preview에서도 OpenBao trust
  데이터를 조회해 trust 스니펫을 출력합니다.
- 런타임 인증이 없으면 trust 스니펫을 출력하지 못하는 이유를 함께 출력합니다.
- `--print-only`/`--dry-run`은 파일/상태를 쓰지 않는 미리보기 모드입니다.

#### 4-4) 수동 설정이 필요한 대표 상황

- `local-file` 방식에서 `agent.toml`에 trust 항목을 직접 고정해 관리하려는 경우
- preview 출력만 보고 설정을 적용하는 경우

### 런타임 배포 정책

`bootroot-agent`는 **호스트 데몬**(예: systemd 유닛)으로 실행됩니다.
Docker 사이드카로 실행하지 않으며, 서비스별 OpenBao Agent도 실행되지
않습니다: 두 전달 모드 모두에서 데몬 자신의 fast-poll 루프가 시크릿을
전달합니다. 한 호스트는 **서로 다른 서비스마다** `bootroot-agent`
프로세스 하나와 agent 구성 하나를 실행합니다 — `[openbao]` 섹션은
AppRole 자격증명을 하나만 담으므로 서로 다른 서비스가 하나의
`agent.toml`을 공유할 수 없습니다. 하나의 구성에 여러 `[[profiles]]`를
두는 것은 같은 서비스의 인스턴스에 대해서만 지원됩니다
([운영 > systemd 운영 절차](operations.md) 참고).

컨테이너로 동작하는 소비 애플리케이션은 계속 지원됩니다: 호스트 데몬이
앱 컨테이너가 bind-mount하는 호스트 디렉터리에 인증서를 기록하고,
post-renew 훅이 컨테이너를 리로드합니다
([운영 > 컨테이너화된 소비 애플리케이션](operations.md) 참고).

### 입력

입력 우선순위는 **CLI 옵션 > 환경 변수 > 프롬프트/기본값**입니다.

- `--registration-id`: 배포 전역에서 유일한 등록 키. 이 등록이 소유하는
  모든 네임스페이스의 이름이 여기에서 파생됩니다 — `state.json` 항목,
  `AppRole`과 정책, `bootroot/services/<key>` KV 서브트리, 관리 대상
  `agent.toml` 블록, fast-poll 상태 파일, remote-bootstrap 아티팩트
  디렉터리.
  - 영소문자/숫자/하이픈만 허용하며, 영숫자로 시작하고 끝나야 하고,
    최대 131자입니다.
  - 인증서 SAN에는 포함되지 않으며, SAN 입력에서 파생하지도 않습니다.
    한 호스트에서 같은 컴포넌트의 여러 등록이 `--service-name`을 공유할 수
    있기 때문입니다. 생략하면 프롬프트로 입력받습니다.
- `--service-name`: SAN의 두 번째 label로 쓰이는 서비스 이름 식별자
  - 단일 DNS label이어야 합니다. 영문자/숫자/하이픈만 허용하며, 최대 63자,
    점(`.`)과 밑줄(`_`)은 허용되지 않습니다.
  - `bootroot-`로 시작할 수 없습니다(대소문자 구분 없이 비교). 이 접두사는
    bootroot 자체 인증서 identity 전용으로 예약되어 있으며, bootroot 컴포넌트가
    자기 것으로 인식하는 이름을 `service add`로 발급받지 못하게 막습니다.
    `roxyd`, `piglet`, `edge-proxy` 같은 일반 컴포넌트 키워드와 `bootroot`
    자체는 영향을 받지 않습니다.
- `--delivery-mode`: 전달 모드 (`local-file` 또는 `remote-bootstrap`).
  참고: `remote-bootstrap`은 실행 파일이 아니라 모드 값이며, 이 모드에서
  사용하는 실행 파일은 `bootroot-remote`입니다.
- `--hostname`: DNS SAN에 사용할 호스트명
  - `--service-name`과 같은 단일 DNS label 규칙을 따릅니다.
- `--domain`: DNS SAN 루트 도메인
  - 점으로 구분된 DNS label들의 DNS 이름이어야 하며, 각 label은
    영문자/숫자/하이픈만 사용할 수 있습니다.
- `--agent-config`: bootroot-agent 설정 파일 경로
- `--cert-path`: 인증서 출력 경로
- `--key-path`: 개인키 출력 경로
- `--secret-id-path`: 서비스 `secret_id`의 절대 경로. `role_id`와
  `eab.json`은 항상 그 형제 파일로 파생됩니다. 생략하면 기본값인
  `<secrets_dir>/services/<svc>/` 아래에 유지됩니다. 두 전달 방식 모두
  상대 경로와, 마지막 경로 구성요소가 `role_id` 또는 `eab.json`인 경로를
  거부합니다. 파생된 형제 파일과 같은 파일을 가리키게 되어 자격 증명을
  덮어쓰기 때문입니다. 경로의 의미는 전달 방식에 따라 다릅니다.
  - `local-file`: 컨트롤 노드가 자격 증명을 기록하는 위치입니다.
    `secret_id`, `role_id`, `eab.json`을 root 소유
    `<secrets_dir>/services/<svc>/` 트리 밖의 에이전트 계정 소유
    디렉터리로 재배치하여, 같은 호스트의 비-root `bootroot-agent`가
    `role_id`/`eab.json`을 읽고 `secret_id`를 다시 쓸 수 있도록 합니다.
    상위 디렉터리는 미리 존재하고 에이전트 소유여야 하며
    `<secrets_dir>` 밖으로 해석되어야 합니다. `<secrets_dir>` 내부로
    해석되는 경로는 거부됩니다. `secret_id`와 `role_id`는 덮어쓰지
    않습니다. 둘 중 하나라도 이미 있으면 아무것도 프로비저닝하거나
    발급하기 전에 추가를 거부합니다. 단, 같은 등록을 같은 경로로
    진행하다 중단된 추가를 완료하는 재실행([중단된 추가](#중단된-추가)
    참고)은 그 실행이 남긴 두 파일을 교체합니다.
  - `remote-bootstrap`: **대상 호스트**가 자격 증명을 두는 위치입니다.
    이 경로는 부트스트랩 아티팩트에 `secret_id_path`로 기록되고,
    `role_id_path`와 `eab_file_path`는 그 옆 경로가 됩니다.
    `--agent-config`, `--cert-path`, `--key-path`가 대상 경로를
    가리키는 것과 같습니다. 컨트롤 노드의 파일 시스템에 대해서는
    검사하지 않으며, 대상 호스트 소유자가 `bootroot-remote bootstrap`
    실행 전에 상위 디렉터리를 준비합니다. 컨트롤 노드는 플래그가 없을
    때와 같이 자체 `role_id`/`secret_id` 사본을
    `<secrets_dir>/services/<svc>/` 아래에 유지하며, 회전과
    `service remove --delete-artifacts`는 이 사본에만 작용합니다.
    `service add`를 다시 실행할 때 멱등으로 처리되려면 같은
    `--secret-id-path`를 반복해야 하며, 다르거나 빠진 경우 중복으로
    거부됩니다.
- `--instance-id`: 서비스 instance_id
  - 숫자만 허용됩니다 (`001`, `42` 등)
- `--auth-mode`: 런타임 인증 모드 (`auto`, `root`, `approle`, 기본값 `auto`)
- `--root-token`: OpenBao root token (환경 변수: `OPENBAO_ROOT_TOKEN`,
  전환/비상 경로)
- `--approle-role-id`: OpenBao AppRole role_id
  (환경 변수: `OPENBAO_APPROLE_ROLE_ID`)
- `--approle-secret-id`: OpenBao AppRole secret_id
  (환경 변수: `OPENBAO_APPROLE_SECRET_ID`)
- `--approle-role-id-file`: AppRole role_id 파일 경로
  (환경 변수: `OPENBAO_APPROLE_ROLE_ID_FILE`)
- `--approle-secret-id-file`: AppRole secret_id 파일 경로
  (환경 변수: `OPENBAO_APPROLE_SECRET_ID_FILE`)
- `--notes`: 메모(선택)
- `--print-only`: 파일/state 변경 없이 안내/스니펫만 출력
- `--dry-run`: preview 모드 별칭(`--print-only`와 동일)

갱신 후 훅 플래그(프리셋):

- `--reload-style`: 리로드 스타일 프리셋 (`sighup`, `systemd`, `docker-restart`, `none`)
- `--reload-target`: 프리셋 대상 (프로세스 이름, systemd 유닛, 컨테이너 이름)

프리셋은 생성된 `agent.toml` 프로필에 다음과 같은 `post_renew` 훅 항목으로 확장됩니다:

- `systemd` + 대상 `nginx` — `systemctl reload nginx`
- `sighup` + 대상 `nginx` — `pkill -HUP nginx`
- `docker-restart` + 대상 `my-container` — `docker restart my-container`
- `none` — 훅 없음

`sighup` 프리셋의 `--reload-target`은 일반 프로세스 이름이어야 합니다
(`comm` 필드, 즉 `argv[0]`의 basename에 매칭되며 Linux에서는
15자로 잘립니다). 프리셋은 `-f` 없이 `pkill -HUP <name>`을
실행하므로 `/`가 포함된 경로 형태의 값은 `service add` 단계에서
거부됩니다. 그렇지 않으면 런타임에 매칭이 조용히 실패합니다.
경로 기반 매칭이 필요하면 저수준 플래그로 `pkill -f`를
명시적으로 사용해야 합니다:

```text
--post-renew-command pkill \
--post-renew-arg -HUP --post-renew-arg -f \
--post-renew-arg <your-path>
```

갱신 후 훅 플래그(저수준):

- `--post-renew-command`: 갱신 성공 후 실행할 훅 명령
- `--post-renew-arg`: 훅 인자 (반복 가능)
- `--post-renew-timeout-secs`: 훅 타임아웃(초, 기본값 `30`)
- `--post-renew-on-failure`: 실패 정책 (`continue` 또는 `stop`, 기본값 `continue`)

프리셋(`--reload-style`/`--reload-target`)과 저수준
커스텀 명령(`--post-renew-*`)을 한 번의 호출에서 함께
지정하여 **두 개**의 갱신 후 훅을 등록할 수 있습니다 —
예를 들어 하나의 갱신에서 컨테이너 소비자를 재시작하고
*동시에* 다른 소비자를 리로드할 수 있습니다. 둘 다
지정하면 방출 순서는 규칙으로 고정됩니다(clap이 복구할 수
없는 CLI 위치가 아니라): **프리셋 항목이 먼저, 그다음
커스텀 명령 항목**이 기록됩니다. 프리셋만 지정하면
동등한 단일 저수준 훅으로 확장됩니다. 이 플래그는
`remote-bootstrap` 전달 모드에서 `bootroot-remote
bootstrap`으로도 전달되며, 그곳에서 모든 훅이 순서대로
보존됩니다.

*커스텀* 명령을 둘 이상(또는 프리셋을 둘 이상) 한 번의
호출에서 등록하는 것은 지원되지 않습니다. 위의 "프리셋
1개 + 커스텀 1개" 조합을 제외하면 플래그는 단일 값으로
유지됩니다.

발급 시점 `secret_id` 정책 플래그:

- `--secret-id-ttl`: 생성되는 `secret_id`의 TTL (생략 시 역할 수준 기본값
  상속). 회전 주기의 최소 2배 이상이어야 합니다
- `--secret-id-wrap-ttl`: `secret_id`에 대한 응답 래핑 TTL (기본값 `30m`)
- `--no-wrap`: `secret_id` 응답 래핑 비활성화
- `--rn-cidrs`: `secret_id` 토큰에 바인딩할 CIDR 범위 (반복 가능,
  예: `--rn-cidrs 10.0.0.0/24 --rn-cidrs 192.168.1.0/24`).
  설정 시 OpenBao는 지정된 범위 밖의 소스 IP에서의 인증을 거부합니다.
  생략 시 기본 동작(CIDR 바인딩 없음)을 유지합니다

이 값들은 `state.json`에 저장되며 `rotate approle-secret-id` 시 적용됩니다.
`--no-wrap`과 `--secret-id-wrap-ttl`은 동일 필드를 제어합니다.
`--no-wrap`은 저장되는 래핑 TTL을 `0`으로 설정하여 래핑을 완전히 비활성화합니다.

인증서/키 그룹 접근 정책:

- `--cert-group <gid-or-name>`: 발급되는 인증서/키 파일과
  상위 디렉터리의 그룹 소유자로 사용할 숫자 gid (또는
  `local-file` 모드에 한해 그룹 이름)
  - 미설정(기본): 호스트-로컬 기본값을 유지합니다 — 상위
    디렉터리 `0700`, `<svc>-key.pem` `0600`, `<svc>-cert.pem`
    `0644`, 운영자의 uid/주 gid 소유.
  - 설정 시: 매 발급/회전마다 그룹-읽기 정책을 적용합니다 —
    key 상위 디렉터리 `0750`, cert 상위 디렉터리 `0755`
    (key와 동일 디렉터리이면 더 엄격한 `0750` 적용), key 파일
    `0640`, cert 파일 `0644`, 두 디렉터리와 두 파일 모두
    지정된 gid가 그룹 소유. 컨테이너로 bind-mount된 인증서/키를
    non-root 사용자로 실행되는 컨테이너 클라이언트가 읽을 수
    있게 됩니다. 회전 시에도 정책이 다시 적용되므로
    운영자가 매번 `chmod`를 다시 걸 필요가 없습니다.
  - `[trust].ca_bundle_path`가 설정된 경우, agent는 발급/회전마다
    `ca-bundle.pem`도 `0644`로 기록하고, 정책이 활성화되어 있으면
    설정된 gid로 `chgrp`합니다. 번들은 발급자/CA 체인 PEM만
    담는 공개 신뢰 자료(private key 미포함)이므로 정책 여부와
    무관하게 `0644`가 사용됩니다. 매 회전마다 모드를 다시
    적용하므로 이전 writer(예: `bootroot-remote bootstrap`의
    `0600` secret-file write)가 남긴 더 좁은 모드도 함께
    덮어씁니다.
  - 모드별 허용 형식:
    - `local-file`: 이름 또는 숫자 gid. 이름은 control host의
      그룹 DB에서 해석됩니다. `service add`/`service update`는
      현재 프로세스가 해당 gid로 `chown`할 수 있는지 검증하므로
      (POSIX는 호출자가 해당 그룹의 보조 멤버이거나 root일 것을
      요구함), 다음 회전이 아닌 설정 시점에 실패가 노출됩니다.
    - `remote-bootstrap`: 숫자 gid만 허용. 이름 형식은 parse
      시점에 거부됩니다 — control host의 NSS와 원격 agent
      host의 NSS가 다를 수 있기 때문입니다. 운영자는 control
      host, 인증서를 기록하는 원격 호스트, 컨테이너 supplementary
      group이 모두 동일한 숫자 gid를 사용하도록 정렬해야 합니다.
  - `--cert-group 0`(root)은 거부됩니다. 운영자 전용 기본값이
    이미 root에 대해 동작하므로 의미가 없으며 명백한 오설정에
    해당합니다.
  - 숫자 gid는 **인증서를 기록하는 호스트의** 그룹 데이터베이스
    (`getgrgid_r`)에 반드시 존재해야 합니다. 다른 호스트(예:
    컨테이너 이미지의 런타임 사용자)에는 존재하지만 실제로
    `chown`을 수행하는 호스트에는 없는 고아(orphan) gid는
    명시적으로 거부됩니다. `local-file`의 경우 control host(즉
    인증서를 기록하는 호스트)에서 `service add` / `service update`
    시점에 검사하고, `remote-bootstrap`의 경우 원격 agent host에서
    `bootroot-remote bootstrap` 시점에 검사하며, 추가로
    `bootroot-agent` 설정 검증에서도 다시 검사합니다. 이 검사가
    없으면 커널은 `chown(-1, gid)`를 무음으로 받아들이지만 gid가
    실제 그룹으로 해석되지 않아 컨슈머는 여전히 `EACCES`를 만나게
    됩니다.
  - 정책이 활성화된 경우 cert 상위 디렉터리는 bootroot가 소유하는
    인증서 출력 디렉터리로 취급됩니다: `0755`로 인해 traversal이
    넓어지므로 무관한 파일을 같은 디렉터리에 두는 것은 지원되지
    않습니다.

인증서/키 소유자 정책:

- `--cert-owner <uid>`: 발급되는 개인 키를 소유할 숫자 uid. 고정
  uid로 실행되며 bind-mount된 디렉터리에서 인증서와 키를 읽는
  컨테이너 안의 서버를 위한 것입니다. 이런 컨테이너의 gid는 보통
  호스트 자체 그룹 데이터베이스의 그룹이기도 하므로(예: gid 999나
  1000), 그룹-읽기 키는 그 호스트 그룹의 모든 멤버도 읽을 수 있게
  됩니다. 이 정책에서는 그 uid(와 root)만 키를 읽을 수 있습니다.
  - 값은 앞뒤 공백을 제거한 뒤 ASCII 숫자로만 이루어진 10진 uid이며,
    1부터 4294967294까지입니다. 두 전달 모드에서 동일하며 어떤 사용자
    데이터베이스로도 해석되지 않습니다: 이 uid는 보통 컨테이너 안의
    사용자를 가리키며, control host나 원격 agent host에는 그 사용자가
    없어도 됩니다. 다음 값은 아무것도 기록되기 전에 거부됩니다:
    - 빈 값: `--cert-owner must not be empty`;
    - 숫자로만 이루어지지 않은 값(사용자 이름, 부호, 중간의 공백):
      `--cert-owner must be a numeric uid (got "<value>"); user names
      are not resolved`;
    - 32비트 uid 범위를 벗어난 값: `--cert-owner "<value>" is not a
      valid numeric uid`;
    - `0`: `--cert-owner 0 (root) is not permitted; without the flag
      the key is owned by the account bootroot-agent runs as`;
    - `4294967295`: `--cert-owner 4294967295 is not permitted; chown
      reads it as "leave the owner unchanged"`.
  - 설정 시: 매 발급/회전마다 agent는 다음과 같이 기록합니다:

    | | `--cert-owner U` |
    | --- | --- |
    | 키 파일 | 소유자 `U`, 그룹 `0`, `0600` |
    | 인증서 파일 | 기록한 계정, `0644` |
    | CA 번들 | 기록한 계정, `0644` |
    | 키 상위 디렉터리 | `0755`, 소유자와 그룹은 변경하지 않음 |
    | 인증서 상위 디렉터리 | `0755`, 소유자와 그룹은 변경하지 않음 |
    | generation 트리 디렉터리 | `0755` |
    | generation 멤버 | 키 `U:0` `0600`, 나머지는 기록한 계정 `0644` |

    키는 스테이징된 파일에서, 그 파일의 열린 디스크립터를 통해, 모드가
    설정되고 제자리로 rename되기 전에 매 기록마다 `U:0`으로
    넘겨집니다. 따라서 갱신은 그 사이에 누군가 소유자나 모드를 바꿨더라도
    다시 적용하며, 컨슈머는 항상 제자리에서 다시 쓰인 파일이 아닌 새
    파일을 받습니다.
  - 디렉터리: uid는 키가 있는 디렉터리를 통과(traverse)할 수 있어야
    하는데, 그 디렉터리의 소유자도 아니고 그룹에도 속하지 않으므로
    키 디렉터리와 인증서 디렉터리 모두 `0755`가 됩니다. 목록 조회로는
    파일 이름만 드러나며, 키를 제외한 모든 파일은 공개 신뢰
    자료입니다. 키 자체의 `0600`과 소유자가 다른 모든 non-root 계정의
    접근을 막습니다. 이 정책에서 두 디렉터리는 bootroot가 소유하는
    출력 디렉터리입니다: `0755`로 인해 traversal이 넓어지므로 무관한
    파일을 같은 디렉터리에 두는 것은 지원되지 않습니다. 디렉터리의
    소유자는 변경되지 않습니다. 두 디렉터리를 root 소유로 두세요:
    어느 한쪽 디렉터리에 쓸 수 있는 계정은 그 안의 파일을 바꿔치기할
    수 있으며, 어떤 정책도 이를 바꾸지 못합니다. root agent가 만든
    디렉터리는 root 소유이므로 uid는 키를 읽을 수 있지만 디렉터리 안의
    어떤 것도 rename, 교체, 삭제할 수 없습니다. `--cert-owner` 서비스마다
    디렉터리를 하나씩 쓰세요: 다른 프로필과 공유하는 디렉터리는 마지막에
    기록한 프로필의 모드를 따릅니다(각 키는 자신의 소유자와 모드를
    유지합니다).
  - 컨테이너에는 개별 파일이 아닌 **디렉터리**를 마운트하세요: 모든
    파일은 rename으로 교체되며, 파일 bind mount는 이전 파일을 계속
    보여줍니다. 컨테이너가 키의 모드도 바꾸지 못하도록 읽기 전용으로
    마운트하세요. 다음 기록이 새 `0600` 키를 게시합니다.
  - uid가 호스트의 계정도 가리킨다면(예: uid 999나 100), 컨테이너와
    마찬가지로 그 한 계정이 키를 읽을 수 있습니다. 어떤 그룹도 읽을 수
    없습니다.
  - `--cert-group`과 함께 쓸 수 없습니다: `service add`는 두 플래그를
    함께 거부하고, `bootroot-agent`와 `bootroot-remote bootstrap`은
    `cert_group_gid`와 `cert_owner_uid`를 함께 담은 프로필이나
    아티팩트를 거부합니다.
  - 이를 적용하려면 `bootroot-agent`가 root(유효 uid 0)로 실행되어야
    합니다: 파일을 다른 uid에 넘기려면 `CAP_CHOWN`이 필요하며, 검사는
    유효 uid에 대해 이루어지므로 `CAP_CHOWN`을 가진 non-root agent도
    거부됩니다. non-root agent는 ACME 요청 전에, 그리고 번들,
    generation, 인증서/키 쌍을 건드리기 전에
    `profile '<label>' sets cert_owner_uid = <uid>, which needs
    bootroot-agent to run as root (it runs as uid <euid>); nothing was
    written`과 함께 발급에 실패합니다. `service add`는 자신을 실행한
    계정의 uid를 검사하지 않습니다: 키는 agent가 기록하며, agent는 다른
    계정으로 실행될 수 있습니다. `bootroot verify`는 agent를 자신의
    실행 계정으로 한 번 실행하므로, 이런 서비스에 대해서는 root로
    실행해야 합니다.
  - 원격 agent host는 `cert_owner_uid`를 아는 `bootroot-remote`
    릴리스를 실행해야 합니다: 이전 릴리스는 이 멤버를 무시하고
    agent가 실행되는 계정 소유의 키를 기록합니다.

지속성: `cert_group_gid`와 `cert_owner_uid`는 `ServiceEntry`에
저장되고, 관리되는 `agent.toml` 프로필 블록에 렌더링되며,
remote-bootstrap 아티팩트로 전달되고, `DaemonProfileSettings`에
노출됩니다 — 회전 시마다 동일한 정책이 다시 적용됩니다.

원자성: 키 파일, 인증서, CA 번들 모두 stage-then-rename 방식으로
기록됩니다 — `state.json`과 `init` 출력 파일을 기록하는 것과 동일한
게시 루틴을 통과합니다. 같은 디렉터리의 임시 파일을 `O_CREAT|O_EXCL`,
`mode=0600`으로 먼저 생성하고, (정책이 활성화된
경우) 그 임시 파일에 `chown`을 적용한 뒤 최종 모드(`--cert-group`
아래의 키는 `0640`, `--cert-owner` 아래이거나 두 정책이 모두 없으면
`0600`, 인증서와 번들은 `0644`)로
설정하고, 마지막으로 목적지에 `rename`합니다. 두 가지가 따라옵니다.
목적지 경로는 최종 정책보다 넓은 모드로 노출되는 순간이 존재하지
않습니다 — 클램프 전 umask 기반의 `0644` 윈도우도, chown 전 운영자
기본 gid 하에서 group-readable로 잠시 노출되는 윈도우도 없습니다.
그리고 회전 중에 목적지를 읽는 소비자 — 리로드되는 서버나 신뢰
저장소를 다시 구성하는 agent — 는 이전 파일이나 완전한 새 파일 중
하나만 보게 되며, 잘린 PEM을 보는 일은 없습니다.

이 rename들 이후에는 상위 디렉터리를 의도적으로 flush하지 않습니다.
rename을 잃는 크래시는 이전 인증서/키/번들을 그대로 남기고 다음
갱신이 재발급하므로, 장애가 아니라 재발급 한 번의 비용에 그칩니다.
반면 bootroot가 다시 읽어 이어서 진행하는 `state.json`과 `init`
출력 파일은 그 flush를 수행합니다.

### 대화형 동작

- 누락된 필수 입력을 프롬프트로 받습니다.
- 식별자 값이 비어 있지 않은지와 DNS/숫자 규칙을 만족하는지, 허용된 enum
  값인지, 경로/상위 디렉터리가 유효한지 확인합니다.
- 다른 서비스가 이미 사용 중인 `--agent-config` 경로로 `local-file`
  서비스를 추가하면 거부합니다. `[openbao]` 섹션은 하나의 AppRole 자격
  증명만 담으므로, 서로 다른 서비스는 각각 별도의 `agent.toml`을
  사용해야 합니다(여러 `[[profiles]]`는 같은 서비스의 인스턴스용입니다).
  이 가드는 대상 파일 자체도 검사합니다. `--strip-config` /
  `--delete-artifacts` 없이 `service remove`를 실행해 다른 서비스의
  bootroot 관리 프로필 블록이 남아 있는 `agent.toml`도 거부됩니다 —
  에이전트가 남은 프로필을 새 서비스의 AppRole 자격 증명으로 fast-poll
  하게 되기 때문입니다. 파일을 재사용하려면 먼저 남아 있는
  `# BEGIN/END bootroot managed profile: <service>` 블록을 삭제하거나
  별도의 `agent.toml`을 사용하세요.
- 실행 전 계획 요약, 실행 후 최종 요약을 출력합니다.

### 출력

- 서비스 메타데이터 요약
- AppRole/정책/secret_id 경로 요약
- 전달 모드 요약(`local-file`은 자동 반영된 `agent.toml` 경로와 자동
  프로비저닝된 `eab.json` 경로, `remote-bootstrap`은
  부트스트랩 아티팩트 + 순서형 원격 handoff 명령 템플릿 출력)
- 출력에 소유/책임 범위를 명시하는 라벨을 함께 표시:
  `Bootroot 자동 반영 항목`, `운영자 실행 항목 (필수)`,
  `운영자 실행 항목 (권장)`, `운영자 실행 항목 (선택)`
- 복붙용 스니펫: daemon 프로필 블록, trust 설정, daemon 실행 명령
  (`bootroot-agent --config <agent.toml> --eab-file <eab.json>`;
  EAB 회전이 적용되려면 `--eab-file`이 필수) — 기본 모드와 preview 모드
  모두 출력

### 중단된 추가

`service add`는 OpenBao 인증에 성공한 뒤, 아무것도 프로비저닝하거나
발급하기 전에 `state.json`의 `pending_service_adds.<registration_id>`에
등록을 기록합니다. `services.<registration_id>`를 기록하는 저장이 이
기록을 제거하므로, 하나의 등록이 두 곳에 동시에 있지 않습니다. 그 사이에
추가가 실패하거나 중단되면 — `secret_id`가 발급되었거나 자격 증명, KV,
`agent.toml` 또는 부트스트랩 아티팩트가 기록된 뒤라도 — 기록이 남으며,
같은 인자로 `service add`를 다시 실행하면 수동 정리 없이 등록이
완료됩니다. local-file `--secret-id-path`를 쓴 경우 재실행은 중단된 실행이
그 경로에 남긴 `secret_id`와 `role_id`를 제거합니다. 다만 다른 등록도 둘 중
하나를 사용하고 있으면 아무것도 제거하지 않고 거부합니다. 대기 중인
기록은 등록이 아닙니다. `service info`, `status`, 회전, DNS 별칭,
`service remove`는 이를 무시합니다.

### 실패 조건

다음 조건이면 실패로 판정합니다.

- `state.json` 누락
- 중복된 `service-name`
- local-file `--secret-id-path`의 `secret_id` 또는 `role_id`가 이미 존재
  (완료 중인 중단된 추가가 남긴 파일은 제외)
- `instance-id` 누락
- OpenBao AppRole 생성 실패

## bootroot service update

`service add`를 다시 실행하지 않고 서비스별 `secret_id` 정책 필드,
cert-group 및 cert-owner 정책, 그리고 갱신 후(post-renew) 훅 구성을
변경합니다.
업데이트 플래그 중 하나 이상이 필요합니다.

### 입력

- `--registration-id`: 등록된 서비스의 등록 키
- `--secret-id-ttl`: 생성되는 `secret_id`의 TTL (서비스별 오버라이드를
  지우고 역할 수준 기본값으로 되돌리려면 `"inherit"` 사용). 회전 주기의
  최소 2배 이상이어야 합니다
- `--secret-id-wrap-ttl`: `secret_id`의 응답 래핑 TTL (기본 래핑 동작을
  복원하려면 `"inherit"` 사용)
- `--no-wrap`: `secret_id`의 응답 래핑 비활성화
  (`--secret-id-wrap-ttl`과 상호 배타)
- `--rn-cidrs`: `secret_id` 토큰에 바인딩할 CIDR 범위 (반복 가능).
  기존 바인딩을 제거하려면 `--rn-cidrs clear` 사용
- `--cert-group <gid-or-name-or-clear>`: 이미 등록된 서비스의
  인증서/키 그룹 접근 정책을 변경합니다. `service add`와 동일한
  형식을 받으며 (`local-file`은 이름 또는 숫자, `remote-bootstrap`은
  숫자만), 추가로 문자열 `clear`를 사용해 기존 정책을 제거하고
  운영자 전용 기본값으로 되돌릴 수 있습니다. `local-file` 서비스의
  경우, 다음 agent 재시작과 다음 회전이 새 정책을 반영하도록
  관리되는 `agent.toml` 프로필 블록을 즉시 다시 렌더링합니다.
  `remote-bootstrap` 서비스의 경우, 새 `cert_group_gid`가 원격
  `agent.toml`에 반영되도록 부트스트랩 아티팩트를
  재발행(`bootroot service add`)하고 원격 agent 호스트에서
  `bootroot-remote bootstrap --artifact <path>`를 다시 실행하라는
  경고를 출력합니다. 근거 및 모드별 수용 규칙은 `service add` 섹션을
  참조하세요. local-file 재렌더링은 `state.json` 저장 이전에 실행되며,
  같은 `--cert-group` 값으로 재실행하더라도 (state에 이미 같은
  값이 저장되어 있더라도) 재렌더링이 다시 트리거됩니다 — 따라서
  이전 재렌더링이 실패한 경우 단순히 동일 명령을 다시 실행하면
  복구되며, `state.json`이 디스크의 관리 프로필보다 앞서나가는
  상황은 발생하지 않습니다.
- `--cert-owner <uid-or-clear>`: 이미 등록된 서비스의 인증서/키
  소유자 정책을 변경합니다. `service add`와 같은 숫자 uid를 같은
  거부 규칙으로 받으며, 추가로 문자열 `clear`(대소문자 무관)를 사용해
  기존 소유자를 제거하고 기본값으로 되돌릴 수 있습니다. 동작은
  `--cert-group`과 정확히 같습니다: 변경은
  `cert_owner_uid: <old> -> <new>`로 보고되며(없으면 `unset`),
  `local-file` 서비스는 state에 이미 같은 값이 있더라도 매 실행마다
  `state.json` 저장 전에 관리되는 `agent.toml` 프로필 블록을 다시
  렌더링하고, `remote-bootstrap` 서비스는 `cert_owner_uid`를 언급하는
  재발행 경고를 출력합니다. 새 모드는 agent의 다음 기록부터
  적용됩니다. 두 플래그는 결과를 검사하기 전에 모두 적용되며, 서비스는
  gid와 소유자를 함께 가질 수 없습니다: 그룹이 있는 서비스에
  `--cert-owner 999`만 지정하면 아무것도 바꾸지 않고
  `--cert-owner and --cert-group are exclusive; service
  <registration-id> would have cert_group_gid <gid> and cert_owner_uid
  <uid>; clear one with "--cert-group clear" or "--cert-owner clear"`로
  거부됩니다. 한 번의 호출로 그룹에서 소유자로 전환하려면
  `--cert-group clear --cert-owner <uid>`를 지정하세요.
- `--reload-style`: 갱신 후 훅의 리로드 스타일 프리셋
  (`sighup`, `systemd`, `docker-restart`, `none`). `service add`와
  동일한 의미를 가집니다. 이전에 구성된 훅을 제거하려면 `none`을
  사용하세요. `none`이 아닌 프리셋은 `--reload-target`(프로세스
  이름, systemd 유닛, 또는 컨테이너 이름)과 함께 사용합니다.
  저수준 `--post-renew-*` 플래그와 함께 지정하여 프리셋 훅과
  커스텀 명령 훅을 한 번의 업데이트에서 등록할 수 있습니다.
  재작성되는 훅 목록은 `service add`와 동일하게 프리셋이 먼저,
  그다음 커스텀 항목 순서로 방출됩니다.
- `--reload-target`: 리로드 스타일 프리셋의 대상.
- `--post-renew-command`, `--post-renew-arg`,
  `--post-renew-timeout-secs`, `--post-renew-on-failure`:
  저수준 훅 구성으로, `service add`와 동일한 의미입니다.

훅 플래그가 하나라도 지정되면 `service update`는 해당 서비스의
전체 훅 목록을 재작성합니다(기존의 "재작성 vs 유지" 규칙).
모든 훅 플래그를 생략하면 현재 훅은 변경되지 않습니다.

`local-file` 서비스의 훅 변경은 관리되는 `agent.toml` 프로필 블록을
즉시 다시 렌더링합니다. `remote-bootstrap` 서비스의 경우 명령이
경고를 출력하며, 운영자는 부트스트랩 아티팩트를 재발행하고 원격
호스트에서 `bootroot-remote bootstrap --artifact <path>`를 다시
실행해 갱신된 훅이 원격 `agent.toml`에 반영되도록 해야 합니다.
근거 및 in-FD 함정에 대한 자세한 내용은
[운영 → 기존 서비스에 훅 재구성](operations.md#기존-서비스에-훅-재구성)을
참조하세요 (이슈 #614).

### 동작

- `state.json`에서 서비스 항목을 읽고 지정된 정책 필드만 갱신합니다.
- 변경사항이 없으면 기록하지 않고 종료합니다.
- 변경 전/후 값의 요약을 출력합니다.
- 다음 발급에 갱신된 정책을 적용하려면 `rotate approle-secret-id`를
  실행하라는 안내를 출력합니다.

### 출력

- 정책 변경 요약 (변경 전 → 변경 후)
- 다음 단계 안내

### 실패 조건

다음 조건이면 실패로 판정합니다.

- `state.json` 누락
- 서비스 미등록
- 업데이트 플래그 미지정
- `--cert-group`과 `--cert-owner`의 결과로 서비스가 gid와 소유자를 함께
  갖게 되는 경우

### 예시

```bash
bootroot service update --registration-id edge-proxy --secret-id-ttl 12h
bootroot service update --registration-id edge-proxy --no-wrap
bootroot service update --registration-id edge-proxy --secret-id-wrap-ttl inherit

# 그룹-읽기 서비스를 컨테이너 uid가 소유하는 키로 전환합니다.
bootroot service update --registration-id edge-proxy \
  --cert-group clear --cert-owner 999

# 기존 서비스에 갱신 후 훅을 재구성 (이슈 #614).
bootroot service update --registration-id review \
  --reload-style sighup --reload-target review
bootroot service update --registration-id aice-web-next \
  --reload-style docker-restart --reload-target aice-web-next
bootroot service update --registration-id edge-proxy --reload-style none

# 한 번의 업데이트에서 훅 두 개를 등록 (이슈 #702): next-app
# 컨테이너를 재시작하고 *동시에* 다른 컨테이너 안의 nginx를
# 리로드합니다. 프리셋이 먼저, 그다음 커스텀 명령 순서로 방출됩니다.
bootroot service update --registration-id aimer-web \
  --reload-style docker-restart --reload-target aimer-web-next-app-1 \
  --post-renew-command docker --post-renew-arg exec \
    --post-renew-arg aimer-web-nginx-prod-1 \
    --post-renew-arg nginx --post-renew-arg -s --post-renew-arg reload
```

## bootroot service remove

서비스를 등록 해제하고 해당 `OpenBao` 자료를 정리합니다. 이는 등록된
서비스의 `--delivery-mode`를 변경하는(예: `local-file` →
`remote-bootstrap`) 지원되는 방법입니다. 서비스를 제거한 뒤 새 모드로 다시
추가하세요. `service add`는 기존 항목의 delivery-mode 전환을 거부하고(중복
서비스 오류로 종료) 따라서 제거 후 재추가가 의도된 흐름입니다. delivery-mode
변경은 어차피 `secret_id` 전달 자료를 재생성하므로, 재추가로 생성되는 새
`AppRole` `role_id`는 정상입니다.

### 입력

- `--registration-id`: 등록된 서비스의 등록 키 (필수)
- `--yes` (별칭 `--force`): 대화형 확인 프롬프트를 건너뜁니다. 비대화형
  사용(CI/스크립트)에 필요하며, 없으면 stdin이 터미널이 아닐 때 명령이
  진행을 거부합니다.
- `--dry-run`: `state.json`이나 `OpenBao`를 변경하지 않고 제거 계획만
  출력합니다.
- `--delete-artifacts`: bootroot 소유의 디스크 아티팩트(인증서/키 파일, 키
  옆에 있으며 키의 사본을 담고 있는 프로필의
  [세대 트리](configuration.md#consistent-snapshots), 서비스별 시크릿
  디렉터리, 원격 부트스트랩 아티팩트 디렉터리)도
  삭제하고 `agent.toml`에서 bootroot 관리 프로필 블록을 제거합니다. **기본은
  비활성:** `service add`는 인증서/키 경로만 기록하며(파일은 이후 회전/에이전트가
  생성) 이 플래그가 없으면 디스크 자료는 보존됩니다. 이 플래그가 있어도
  `agent.toml`은 관리 블록만 제거하는 방식으로 편집되므로 운영자 소유 설정
  파일은 삭제되지 않습니다. `--strip-config` / `--delete-artifacts` 없이
  제거하면 관리 프로필 블록이 `agent.toml`에 남으며, 이후 *다른* 서비스가
  그 설정을 재사용하는 `service add`는 남은 블록을 정리하기 전까지
  거부됩니다.
- `--strip-config`: 인증서/키 파일이나 서비스별 시크릿 디렉터리는
  삭제하지 않고 `agent.toml`에서 bootroot 관리 프로필 블록만
  제거합니다. 서비스가 여전히 서비스 중이라 인증서/키는 유지해야 하지만
  낡은 관리 블록은 제거해야 하는 라이브 delivery-mode 전환을 위한
  플래그입니다. 해당 서비스의 `[[profiles]]` 항목과 마커 주석만 제거하며,
  마커 주석 사이에 물리적으로 위치하더라도 실행 중인 에이전트가 의존하는
  전역 `[trust]`, `[openbao]`, `[acme]` 테이블은 보존합니다.
  `--delete-artifacts`에 포함되며(둘을 함께 지정하면 중복이나
  무해) `--delete-artifacts`와 마찬가지로 *어느* delivery-mode의 마커로
  기록된 블록이든 제거하므로 반대 모드(또는 이전 바이너리)가 남긴 블록도
  기록한 경로와 무관하게 정리됩니다.
- 런타임 인증 플래그(`--root-token`, `--root-token-file`,
  `--approle-role-id`/`--approle-secret-id`, `--auth-mode`, …):
  `service add`와 동일하며, 제거를 위해 `OpenBao`에 인증하는 데 사용됩니다.

### 동작

- `state.json`에서 서비스 항목을 읽어 제거 계획을 출력합니다: `AppRole`과
  정책(상태에 저장된 이름 기준), 서비스별 KV 경로, 그리고
  `--delete-artifacts` 사용 시 삭제할 디스크 파일.
- 원격 정리를 먼저 수행합니다: 서비스별 KV 경로(`eab`,
  `http_responder_hmac`, 트러스트 항목, 그리고 `remote-bootstrap`
  서비스의 경우 `secret_id`), `AppRole`, 정책을 삭제합니다. 각 삭제는
  이미 없는 리소스를 허용하므로 부분 실패 후에도 안전하게 재실행할 수
  있습니다.
- `state.json` 항목은 **마지막에** 제거합니다. 모든 원격(그리고
  `--delete-artifacts` 시 디스크) 정리가 성공한 뒤에만 제거됩니다. 부분
  실패는 항목과 저장된 role/policy 이름을 남겨두어 재실행이 남은 삭제를
  마칠 수 있게 합니다.
- `bootroot-http01` 응답기의 HTTP-01 별칭 집합을 갱신하여 제거된 서비스의
  별칭을 제거합니다. **결과 별칭 집합이 비게 되는 경우에도** 마찬가지입니다
  (마지막 별칭 보유 서비스를 제거해도 응답기는 기본 별칭만으로 다시
  연결됩니다).

### 출력

- 제거 계획
- 리소스별 제거됨 / 이미 없음 라인
- 성공 확인, 또는 부분 실패 시 남은 리소스 보고와 재실행 안내

### 실패 조건

다음 조건이면 실패로 판정합니다.

- `state.json` 누락
- 등록되지 않은 서비스
- 원격 또는 디스크 삭제 실패(재실행을 위해 `state.json` 항목은 유지됨)

### 예시

```bash
# 제거 계획 미리보기.
bootroot service remove --registration-id edge-proxy --dry-run

# 서비스 등록 해제(OpenBao AppRole/정책/KV 정리; 인증서/키 및 agent.toml 보존).
bootroot service remove --registration-id edge-proxy --yes

# delivery-mode를 local-file에서 remote-bootstrap으로 변경. 재등록과 이어지는
# 부트스트랩이 낡은 관리 블록을 그 자리에서 교체하므로 agent.toml을 수동으로
# 편집할 필요가 없습니다. 라이브 전환에서는 remove 단계에 --strip-config를
# 추가해 (인증서/키는 유지하면서) 블록을 미리 정리할 수 있습니다.
bootroot service remove --registration-id edge-proxy --yes --strip-config
bootroot service add --registration-id edge-proxy --service-name edge-proxy \
  --delivery-mode remote-bootstrap ...

# 디스크 아티팩트와 관리 agent.toml 블록을 포함한 전체 정리.
bootroot service remove --registration-id edge-proxy --yes --delete-artifacts
```

## bootroot service info

등록된 서비스 정보를 조회합니다.

### 입력

- `--registration-id`: 등록된 서비스의 등록 키

### 출력

- 서비스 타입/경로/AppRole/시크릿 경로 요약
- daemon 프로필/실행 명령 스니펫(실행 명령에는 `--eab-file`이 포함되며,
  EAB 회전이 적용되려면 필수입니다)

### 실패 조건

다음 조건이면 실패로 판정합니다.

- `state.json` 누락
- 등록되지 않은 서비스

## bootroot verify

bootroot-agent를 one-shot으로 실행해 발급을 검증합니다. 서비스 온보딩 직후
또는 설정 변경 후에 실제 발급이 가능한지 확인할 때 사용합니다.
`local-file` 서비스의 경우 one-shot 실행은 문서화된 데몬 실행 명령과
동일하게 서비스의 `eab.json`(`secret_id` 옆)을 가리키는 `--eab-file`을
포함하므로, EAB가 필요한 CA에서도 데몬과 같은 발급 경로를 검증합니다.
검증 이후에도 **주기적 갱신을 원하면 bootroot-agent를 상시 모드로
실행**해야 합니다(oneshot 없이 실행). CLI로 전달한 오버라이드
(예: `--http-responder-hmac`, `--ca-url`)는 데몬 재시도 시에도
유지되므로, 해당 플래그는 `--oneshot`과 동일하게 동작합니다.

### 입력

- `--registration-id`: 등록된 서비스의 등록 키
- `--agent-config`: bootroot-agent 설정 경로 (선택, 기본은 등록된 값)
- `--agent-binary`: `bootroot-agent` 바이너리 경로 (선택). 지정하지 않으면
  실행 중인 `bootroot` 바이너리와 같은 디렉터리를 먼저 탐색하고,
  없으면 `$PATH`에서 찾습니다.
- `--db-check`: ca.json DSN으로 DB 연결/인증 점검
- `--db-timeout-secs`: DB 연결 타임아웃(초, 기본값 `2`)

### 대화형 동작

- 누락된 필수 입력을 프롬프트로 받습니다.
- 입력값은 비어 있지 않은지 확인합니다.
- 실행 전 계획 요약, 실행 후 최종 요약을 출력합니다.

### 출력

- cert/key 존재 여부
- CA 번들 구성 점검(`[trust].trusted_ca_sha256`의 모든 지문이
  `[trust].ca_bundle_path`에 포함되어 있는지 확인)
- 검증 결과 요약
- DB 연결 점검 결과(옵션 사용 시)

### 실패 조건

다음 조건이면 실패로 판정합니다.

- bootroot-agent 실행 실패
- cert/key 파일 누락
- `ca_bundle_path`에 `trusted_ca_sha256`의 지문이 누락된 경우
  (예: 발급 후 중간 인증서만 남아 기본 TLS 클라이언트 검증이
  실패하는 상태)

## bootroot rotate

시크릿 회전을 수행합니다. `state.json`을 기준으로 경로를 찾고,
OpenBao와 통신해 값을 갱신합니다.

지원 서브커맨드:

- `rotate stepca-password`
- `rotate db`
- `rotate responder-hmac`
- `rotate approle-secret-id`
- `rotate trust-sync`
- `rotate force-reissue`
- `rotate ca-key`
- `rotate openbao-recovery`
- `rotate registrar-internal-credential`
- `rotate eab-clear`
- `rotate infra-cert`

### 입력

공통:

- `--state-file`: `state.json` 경로 (선택)
- `--compose-file`: compose 파일 경로 (기본값 `docker-compose.yml`)
- `--openbao-url`: OpenBao API URL (선택)
- `--openbao-allow-classical-key-exchange`: `<secrets_dir>/certs/`에 로컬
  CA 번들이 없고 OS 신뢰 저장소로 검증하는 HTTPS OpenBao 연결에 라이브러리
  기본값(X25519MLKEM768 우선, 이후 고전 그룹)과 TLS 1.2 이상을 허용합니다.
  번들이 있으면 항상 TLS 1.3과 X25519MLKEM768을 사용하며, HTTP에도 효과가
  없습니다. 기본값은 `false`이며 이후 명령은 `state.json`의 값을 따릅니다.
  `bootroot init`은 이 플래그 값을 이후 명령에서 사용하도록 기록합니다.
- `--kv-mount`: OpenBao KV 마운트 경로 (선택)
- `--secrets-dir`: 시크릿 디렉터리 (선택)
- `--auth-mode`: 런타임 인증 모드 (`auto`, `root`, `approle`, 기본값 `auto`)
- `--root-token`: OpenBao root token (CLI 플래그, 전환/비상 경로).
  `--root-token-file`과 함께 쓸 수 없습니다.
- `--root-token-file`: OpenBao root token이 들어 있는 파일 경로.
  우선순위는 `--root-token-file` > `--root-token` >
  `OPENBAO_ROOT_TOKEN` 환경 변수 > 대화형 프롬프트입니다.
  파일은 다른 사용자 읽기 권한이 없어야 합니다 (`0o644`는 거부되며
  `chmod 0600` 안내가 출력됩니다). 그룹 공유 CI/운영 계정을 위한
  `0o640`은 허용됩니다.
- `--approle-role-id`: OpenBao AppRole role_id
  (환경 변수: `OPENBAO_APPROLE_ROLE_ID`)
- `--approle-secret-id`: OpenBao AppRole secret_id
  (환경 변수: `OPENBAO_APPROLE_SECRET_ID`)
- `--approle-role-id-file`: AppRole role_id 파일 경로
  (환경 변수: `OPENBAO_APPROLE_ROLE_ID_FILE`)
- `--approle-secret-id-file`: AppRole secret_id 파일 경로
  (환경 변수: `OPENBAO_APPROLE_SECRET_ID_FILE`)
- `--show-secrets`: stdout의 민감 필드를 마스킹하지 않고 평문으로 표시
- `--yes` / `-y`: 확인 프롬프트 생략. `rotate` 하위에서 위치에 상관없이
  허용됩니다 (예: `rotate force-reissue --yes`나
  `rotate --yes force-reissue`).

출력 동작:

- 기본값으로 rotate 서브커맨드의 민감한 stdout 필드는 마스킹됩니다.
- 평문 stdout이 정말 필요한 경우에만 `--show-secrets`를 사용하세요.
- 이 동작은 root token, unseal keys 같은 요약 출력에 적용됩니다.
- `rotate openbao-recovery`의 `--output`은 stdout 마스킹과 별개입니다.
  자격증명 평문은 지정한 파일에 기록하고, stdout에는 요약과 출력 경로만
  표시합니다.

서브커맨드별:

#### `rotate stepca-password`

- `--new-password`: 새 step-ca 키 비밀번호(선택, 미지정 시 자동 생성)
- 구현 참고: bootroot는 비대화형 Docker 환경에서 overwrite 확인 프롬프트로
  인한 실패를 막기 위해 `step crypto change-pass`를 `-f`(`--force`)와 함께
  실행합니다.

#### `rotate db`

- `--db-admin-dsn`: DB 관리자 DSN (환경 변수 `BOOTROOT_DB_ADMIN_DSN`).
  해석 우선순위: 이 플래그 → OpenBao KV의 `bootroot/stepca/db_admin`
  (`init --enable db-provision`이 작성, 운영자/root 토큰만 읽기 가능).
  둘 다 사용할 수 없으면 두 경로를 명시한 메시지와 함께 실패합니다.
  KV의 `db_admin`을 정책에서 제외한 AppRole 토큰으로 실행할 때 또는
  외부 관리 admin 자격을 사용할 때 플래그를 명시적으로 전달하세요.
  `ca.json.db.dataSource`는 **사용하지 않습니다**: 이 필드는 런타임
  (`stepca`) DSN을 저장하며, 이를 admin DSN으로 사용한 것이 §2의
  자기 ALTER 버그의 원인이었습니다. KV 경로를 사용했고 admin DSN의
  사용자가 회전 대상 런타임 사용자와 같은 경우(번들 동일 역할
  토폴로지), `provision_db_sync` 완료 후 `rotate db`가
  `bootroot/stepca/db_admin`도 새 비밀번호로 다시 기록하므로 다음
  회전이 인증에 실패하지 않습니다(#588 §2).
- `--db-password`: 새 DB 비밀번호
  (선택, 미지정 시 자동 생성, 환경 변수: `BOOTROOT_DB_PASSWORD`)
- `--db-timeout-secs`: DB 점검 타임아웃(초, 기본값 `2`)

#### `rotate responder-hmac`

새 HMAC을 `bootroot/responder/hmac`과, 모든 `state.json` 서비스 및 모든
registrar 관리 identity의 `http_responder_hmac` 레코드에 기록합니다
([실행 중인 에이전트로의 회전 전파](operations.md#실행-중인-에이전트로의-회전-전파) 참고).

bootroot 내부 registrar 자격 증명을 가진 호스트에서는
`secrets/registrar-internal/agent.toml`의 `[acme] http_responder_hmac`도
다시 쓰고(파일의 다른 줄은 그대로 둡니다) registrar 엔드포인트 데몬에
`SIGHUP`을 보냅니다. 이 데몬은 아무것도 폴링하지 않으므로 이것이 새
HMAC을 받는 경로입니다. 이 파일은 root 소유 `0600`이므로 그런 호스트에서는
명령을 root로 실행해야 합니다. 권한 없이 실행하면 아무것도 쓰지 않고
해당 파일을 명시하며 거부됩니다.

- `--hmac`: 새 responder HMAC(선택, 미지정 시 자동 생성)

#### `rotate approle-secret-id`

AppRole `secret_id`를 회전합니다 — 등록된 서비스 하나, 등록된 모든
서비스 일괄, 또는 장기 실행 인프라 OpenBao Agent
(`openbao-agent-stepca` / `openbao-agent-responder`)가 사용하는 인프라
역할 중 하나를 대상으로 하며, 세 선택자 중 정확히 하나가 필요합니다:

- `--registration-id`: 대상 등록 키. `bootroot-runtime-rotate-role`
  자격증명으로 인증합니다. `registrar_binding`이 `active`인 registrar
  관리 identity도 받습니다(바인딩을 직접 읽으므로 `list` 권한이
  필요하지 않습니다). `creating`인 identity는 발급이 끝나지 않았으므로
  거부됩니다.
- `--all-services`: `state.json`에 등록된 모든 서비스(`local-file`과
  `remote-bootstrap` 전달 모드 모두)를 한 번의 호출로 회전하고,
  `state.json`에 registrar endpoint가 기록되어 있으면 이어서
  `registrar_binding`이 `active`인 모든 registrar 관리 identity를
  회전합니다. `bootroot-runtime-rotate-role` 자격증명으로 인증합니다.
  스케줄 작업용으로 설계되었습니다(`--yes`): 서비스별 실패가 있어도
  계속 진행하고, 대상별 요약을 출력하며, 하나라도 실패하면 0이 아닌
  코드로 종료합니다. 바인딩이 아직 `creating`인(또는 열거 후 등록
  해제된) registrar identity는 건너뜀으로 보고되며, 건너뜀은 실패가
  아닙니다. 해석할 수 없는 바인딩은 대상별 실패이고, registrar
  identity 열거 자체의 실패도 실패로 집계됩니다 — 어느 경우든
  `state.json` 서비스는 회전됩니다. 회전하거나 건너뛰거나 실패할
  대상이 하나도 없을 때만 no-op 성공입니다: `state.json`에 서비스가
  없고, 열거된 registrar 관리 identity도 없는(또는 registrar endpoint가
  기록되어 있지 않은) 경우입니다. `state.json`이 비어 있는 것만으로는
  충분하지 않습니다 — registrar identity는 여전히 회전되고, 열거가
  실패하면 실행도 실패합니다.
  인프라 역할은 의도적으로 제외됩니다(별도 자격증명 — 아래 참고). 두
  `--infra` 호출을 함께 스케줄하세요.
- `--agent-config <path>`: registrar 데몬이 사용하는 운영자의
  `bootroot-agent` 설정 파일 — `bootroot init --agent-config`가 받는
  것과 같은 파일이며, 생성된 `registrar-internal/agent.toml`이
  아닙니다. 바인딩이 `active`인 registrar 관리 identity를 회전하게 될
  때 필요합니다. 이 경우 플래그가 없거나 파일을 읽을 수 없거나 유효하지
  않으면 어떤 대상에도 `secret_id`를 발급하기 전에 거부합니다. 이
  거부 메시지는 키와 무엇이 잘못되었는지를 알려 주지만, responder와
  EAB HMAC도 담긴 이 파일의 값은 출력하지 않습니다. 그 밖의 경우에는
  필요하지 않으며 읽지도 않습니다. `--infra`와 함께 쓸 수 없습니다.
- `--infra <stepca|responder>`: 대상 인프라 역할
  (`bootroot-stepca-role` / `bootroot-responder-role`).
  `bootroot-infra-rotate-role` 자격증명을 기존 `--auth-mode approle`
  플래그로 전달해 인증합니다.
- `--rotate-bound-cidrs`: `bootroot-infra-rotate-role` 자격증명을
  바인딩할 CIDR 범위 (반복 가능). `--infra`와 함께만 유효하며 루트 토큰
  프로비저닝 실행에서만 적용됩니다. 바인딩은 `state.json`에 기록되어
  발급되는 운영자 자격증명과 이후의 모든 자체 재발급에 적용됩니다.
  생략하면 기록된 바인딩이 유지됩니다(재적용된 바인딩이 출력됩니다).
- `--clear-rotate-bound-cidrs`: 기록된 `--rotate-bound-cidrs` 바인딩을
  제거하고 운영자 자격증명을 바인딩 없이 발급합니다. `--infra`와
  함께만 유효하며 루트 토큰 프로비저닝 실행에서만 적용되고
  `--rotate-bound-cidrs`와 함께 쓸 수 없습니다. 기록된 CIDR이 회전
  작업을 잠근 경우의 복구 경로입니다 — 프로비저닝 실행이 새 바인딩을
  기록하기 전까지 이후 자체 재발급은 바인딩 없이 발급됩니다.
- `--if-due <duration>`: 회전 시점이 되었을 때만 회전하므로 스케줄러가
  명령을 자주(예: 매시간) 실행할 수 있습니다. `--all-services`와
  `--infra`와 함께 쓸 수 있으며 `--registration-id`(및 위의 두
  프로비저닝 플래그)와는 함께 쓸 수 없습니다. `state.json`에 기록된
  대상의 마지막 완전 성공 회전이 `<duration>`(예: `11h30m`)보다 최근이면
  로그인, 파일 쓰기, 사이드카 재시작 없이 0으로 종료합니다. 출력은 정확히
  한 줄입니다: `if-due: skipped target=<target> last-success=<instant>
  due-at=<instant>`(종료 코드 0), `if-due: rotated target=<target>`(종료
  코드 0, 요약 다음), `if-due: backing_off target=<target>
  logins=<n>/<budget> retry-at=<instant>`(종료 코드 1, 로그인 없음),
  `if-due: budget_spent target=<target> logins=<n>/<budget>`(종료 코드
  1, 로그인 없음). 회전을 시도했다가 실패한 실행은 이 줄을 출력하지 않고
  1로 종료합니다. 대상은 `all_services`, `infra_stepca`,
  `infra_responder`이며, 예산은 `all_services`가 4, 각 인프라 대상이
  2입니다. 실행이 `--approle-secret-id-file`에서 `secret_id`를 읽는
  AppRole로 인증하지 않거나, `<duration>`이 0이거나 rotate 역할
  `secret_id` TTL의 절반보다 크면 OpenBao 요청 없이 1로 종료합니다.
  [운영 > AppRole secret_id 회전 스케줄링](operations.md#approle-secret_id-회전-스케줄링)을
  참고하세요.

두 자격증명은 의도적으로 비대칭입니다: runtime-rotate 자격증명은 서비스
AppRole만 다룰 수 있고 인프라 역할은 다룰 수 없으며(인프라 역할은 CA
핵심 시크릿을 읽으므로 해당 `secret_id` 발급 권한은 권한 상승 경로가
됩니다), infra-rotate 자격증명은 인프라 `secret_id`를 발급할 수 있지만
KV는 전혀 읽을 수 없습니다. 각 자격증명은 **자기 자신의** `secret_id`만
재발급할 수 있습니다 — 예약된 회전 작업이 스스로 만료되지 않게 하는
자체 재발급입니다.

자체 재발급(mint-own-last): 실행이 rotate AppRole로 인증했고 해당
호출의 모든 대상이 성공하면, 명령은 인증에 사용한 자격증명을
재발급하고(`num_uses = 6`, 기록된 `--rotate-bound-cidrs` 바인딩 재적용)
새 `secret_id`를 로그인으로 검증한 뒤 `--approle-secret-id-file`로
전달된 파일을 원자적으로 교체합니다. 인라인/환경 변수로 공급된
secret_id에는 교체할 파일이 없으므로 경고를 출력하고 자체 재발급을
건너뜁니다. 루트 토큰 실행은 자체 재발급을 하지 않습니다. 성공한 호출은
`state.json`에 `last_secret_id_rotation`도 기록하며, `bootroot status`가
이를 데드맨 신호로 감시합니다.
[운영 > rotate 자격증명 자체의 secret_id (자체 재발급)](operations.md#rotate-자격증명-자체의-secret_id-자체-재발급)을
참고하세요.

registrar 관리 identity의 경우 `[registrar]` 테이블의
`secret_id_num_uses`, `secret_id_ttl`, `secret_id_token_bound_cidrs` —
registrar mint가 발급할 때와 같은 옵션 — 로
`bootroot-service-<registration_id>`에 새 `secret_id`를 발급하고, 이를
`bootroot/services/<registration_id>/secret_id`에 기록합니다. 호스트의
fast-poll 루프가 `remote-bootstrap` 서비스와 똑같이 이 값을 가져갑니다.
응답 래핑은 사용하지 않습니다. 새 값은 CIDR 바인딩도 사용 횟수 제한도
없을 때(`secret_id_num_uses = 0`)에만 기록 전에 로그인으로 검증합니다.
로그인은 사용 횟수를 하나 소모하는데, 사용 횟수가 제한된 자격증명은
그 횟수를 호스트가 써야 하기 때문입니다. 그 밖의 경우에는 검증 없이
기록하며 로그인 확인 줄을 출력하지 않습니다. 이전 `secret_id`는
폐기하지 않으며 TTL에 따라 만료됩니다.

인프라 대상의 경우 새 `secret_id`를
`<secrets_dir>/openbao/<stepca|responder>/secret_id`에 원자적으로(모드
`0600`) 기록하고, `role_id` 파일이 없으면 백필하며, 인프라 에이전트가
재인증하도록 `bootroot-openbao-agent-stepca` /
`bootroot-openbao-agent-responder` 컨테이너를 재시작한 뒤, AppRole
로그인으로 새 자격증명을 검증합니다(인프라 역할에는 CIDR 바인딩이
없으므로 이 검증은 항상 수행됩니다).

업그레이드 경로: `bootroot-infra-rotate-role`이 생기기 전에 초기화된
배포에는 이 역할과 정책이 없습니다. 루트 토큰(`--auth-mode root` 또는
`--root-token(-file)`)으로 `--infra` 회전을 한 번 실행하면 둘 다
생성되어 `state.json`에 기록되고, 새 역할의 `role_id`와
`secret_id`(`--show-secrets`가 없으면 마스킹됨)가 출력되어 이후 day-2
회전을 범위가 제한된 자격증명으로 전환할 수 있습니다. 프로비저닝
실행은 `init --secret-id-ttl`로 기록된 `secret_id` TTL을 유지하며
역할을 기본값으로 되돌리지 않으므로, 실제 자격증명의 수명이 `bootroot
status`가 `state.json`에서 유도하는 임계값과 계속 일치합니다. AppRole
자격증명으로 실행하면 프로비저닝을 시도하지 않으며, 역할이 없으면 힌트와
함께 권한 오류가 표시됩니다.

#### `rotate trust-sync`

CA 인증서 지문과 번들 PEM을 OpenBao에 동기화하고, 등록된 모든 서비스의
서비스별 KV 경로와 모든 registrar 관리 identity(`registrar_binding`
레코드가 있는 registration id)의 KV 경로에 trust 페이로드를 기록해 각
서비스의 trust 데이터를 갱신합니다. 요약에는 기록한 id가 모두 표시됩니다.
로컬과 원격 서비스 모두 같은 방식으로 수렴합니다. 각 서비스의
`bootroot-agent` fast-poll 루프가 갱신된 페이로드를 읽어 에이전트 설정의
`[trust]` 섹션과 디스크의 CA 번들 PEM을 다시 기록합니다. 명령 자체는
서비스 파일을 직접 수정하지 않습니다.

추가 인수 없음.

#### `rotate force-reissue`

서비스의 인증서를 즉시 재발급하도록 트리거합니다.

`local-file` 서비스의 경우 기록된 cert/key 파일을 삭제하고
bootroot-agent 호스트 데몬에 SIGHUP(데몬 설정 경로에 대한
`pkill -HUP`)을 보내 다음 루프 틱에서 재발급을 수행합니다.

`--delivery-mode remote-bootstrap` 서비스의 경우 제어 플레인에는 원격
호스트로의 푸시 채널이 없어 cert 파일을 원격에서 삭제할 수 없습니다.
대신 OpenBao의 `{kv_mount}/data/bootroot/services/<registration_id>/reissue`
경로에 `requested_at` 및 `requester` 필드를 포함한 버전 관리된 재발급
요청을 기록합니다. 원격 bootroot-agent에는 `agent.toml`의 `[openbao]`
섹션이 **필수**이며(`bootroot-remote bootstrap`이 매 실행마다 자동으로
주입합니다), `fast_poll_interval`(기본 30초) 주기로 이 경로를 폴링합니다.
마지막으로 적용한 버전보다 새로운 KV v2 버전을 발견하면 즉시 ACME 갱신을
트리거하고, 성공 시 `completed_at` 및 `completed_version`을 다시 기록해
제어 플레인이 종단 간 지연을 관측할 수 있게 합니다.

입력:

- `--registration-id`: 재발급 대상 등록 키
- `--requester`: 재발급 KV 페이로드에 기록할 운영자 라벨(선택). 지정하지
  않으면 `$USER` / `$LOGNAME`을 사용하며, 둘 다 없으면 `unknown`이
  사용됩니다.
- `--wait`: bootroot-agent가 완료를 보고할 때까지(또는 타임아웃까지)
  대기합니다. `--delivery-mode remote-bootstrap` 서비스는 KV 재발급
  경로의 `completed_at`을 폴링하고, local-file 서비스는 `paths.cert`
  파일의 시리얼이 바뀔 때까지 폴링합니다(드물게 동일 시리얼로
  재발급되는 경우만 mtime을 보조 지표로 사용). 성공 시 요약 줄에는
  종단 간 지연(remote는 KV 페이로드의 `completed_at - requested_at`,
  local은 신호 직후부터 새 인증서가 기록될 때까지의 wall-clock 시간)이
  사람이 읽기 쉬운 형식으로 함께 출력됩니다.
- `--wait-timeout`: `--wait`가 설정된 경우 최대 대기 시간. humantime
  형식(예: `90s`, `2m`)을 사용합니다. 기본값 `2m`.

`--wait` 없이 실행하면 KV 쓰기(remote) 또는 SIGHUP/재시작 신호(local)
직후 즉시 반환합니다. bootroot-agent는 다음 polling 주기 안에 재발급을
반영합니다. `--wait` 타임아웃은 오류가 아닙니다: 요청은 큐에 남아
있으므로 agent는 다음 polling에서 여전히 처리합니다.

#### `rotate ca-key`

step-ca가 사용하는 CA 키 쌍을 회전합니다. 기본 동작은 중간 CA 키 쌍만
교체하며, `--full` 옵션을 주면 루트 CA와 중간 CA 키 쌍을 모두 교체합니다.

두 모드 모두 8단계 멱등(idempotent) 워크플로를 사용합니다.
`rotation-state.json` 파일이 진행 상태를 추적하므로, 실패 후 재실행하면
마지막으로 완료된 단계부터 자동으로 이어서 진행합니다. 이 파일은 동시
수정도 방지합니다.

단계:

- Phase 0 — 사전 점검: 필수 파일 존재 확인, 현재 fingerprint 조회
- Phase 1 — 백업: 현재 cert/key 파일 백업
- Phase 2 — 생성: 새 CA 키 쌍 및 인증서 생성
- Phase 3 — 가산적 trust: 먼저 `state.json` → `infra_certs`에 `postgres`
  항목이 있으면 PostgreSQL 서버 인증서를 새 중간 CA로 재발급하고 `SIGHUP`으로
  PostgreSQL을 재로드(`--skip reissue`로 건너뛸 수 없음)한 뒤, 전이
  trust(기존 + 신규 fingerprint, 두 CA
  세대를 모두 담은 `ca-bundle.pem`)를 OpenBao(`bootroot/ca`, 모든
  `state.json` 서비스, 모든 registrar 관리 identity)에 기록해 서비스가
  기존/신규 인증서를 모두 수락하고 회전이 진행 중인 동안에도 `bootroot
  verify`가 통과하도록 함(`--pause-before-step-ca`로 시작한 회전은
  PostgreSQL 인증서를 Phase 4에서 재발급합니다.
  [step-ca 전환 전 일시 중지](#pausing-before-step-ca-switches) 참고)
- Phase 4 — step-ca 재시작: step-ca 컨테이너를 재시작해 새 키 쌍 적용
  (`--pause-before-step-ca`로 시작한 회전은 대신 스테이징된 세대를 제자리로
  옮기고 step-ca를 다시 생성합니다)
- Phase 5 — 재발급: 서비스 cert/key 삭제 후 bootroot-agent 호스트 데몬에
  시그널(SIGHUP)을 보내 새 CA로 재발급 유도. remote-bootstrap 서비스의
  경우 버전 관리된 재발급 요청을 OpenBao KV에 기록하며, 원격 agent가
  fast-poll 주기에 이를 처리합니다(`rotate force-reissue` 참고).
  모든 registrar 관리 identity도 동일한 KV 재발급 요청을 받습니다.
  회전은 이 요청들의 완료를 기다리지 않습니다.
  서비스 인증서가 새 중간 CA를 발급자로 명시하고 *동시에* 그 중간 CA의
  키로 서명된 경우에만 이미 이전된 것으로 보고 건너뜁니다. 이름만으로는
  판단하지 않습니다: 모든 회전이 중간 CA를 같은 이름으로 만들기 때문에
  이전 세대의 인증서도 같은 이름을 발급자로 명시합니다. 그 밖의 모든
  서비스는 여기서 재발급되며, 그중 `local-file` 서비스는 새 인증서가
  자리 잡을 때까지 Phase 6을 막습니다
- Phase 6 — trust 확정: 최종 trust(신규 fingerprint만)를 OpenBao
  (`bootroot/ca`, 모든 `state.json` 서비스, 모든 registrar 관리
  identity)에 기록해 기존 fingerprint를 제거한 뒤, 인프라 OpenBao Agent
  (`openbao-agent-stepca` / `openbao-agent-responder`)를 재시작해 전이
  핀 목록 서빙을 즉시 중단시킵니다. 서비스 에이전트는 스스로 수렴합니다:
  각 bootroot-agent의 fast-poll 루프가 `fast_poll_interval` 이내에
  확정된 `agent.toml` trust 핀과 `ca-bundle.pem`을 반영합니다
- Phase 7 — 정리: `rotation-state.json` 삭제, 선택적으로 백업 파일 제거

중간 CA만 교체하는 모드는 3-fingerprint 전이 trust(기존 루트, 기존 중간,
신규 중간)를 사용합니다. 전체 모드는 4-fingerprint 전이 trust(기존 루트,
기존 중간, 신규 루트, 신규 중간)를 사용합니다.

[registrar 엔드포인트](operations.md#bootroot-내부-자격-증명)를 제공하는
호스트에서는 **전체** 모드가 Phase 4 직후, Phase 4가 기록되기 전에 번호가
없는 필수 단계를 하나 더 실행합니다. 이 단계는 bootroot 내부 자격증명의
`auth/cert` 항목, 리프 자료, 저장된 루트 fingerprint를 교체합니다. 새
리프는 새 중간 CA 키로 오프라인 서명하므로 `rotate infra-cert`와
마찬가지로 Docker, 중간 CA 키, `password.txt`가 필요하며, 인증 항목은 그
인증서 하나에 고정됩니다.
`--skip reissue`는 Phase 5만 건너뛰며 이 단계는 건너뛸 수 없고, 이
단계에는 `root` 정책을 가진 OpenBao 토큰이 필요합니다. 따라서 이런
호스트에서는 전체 모드를 `--auth-mode approle`로 실행할 수 없습니다.
Phase 3과 Phase 6도 해당 자격증명의 전용 trust 번들과 핀을 각각 확장하고
축소합니다. 중간 CA만 교체하는 모드는 이 자산을 전혀 건드리지 않습니다.
인증 항목이 리프 자체에 고정되어 있고, 그 리프는 발급자가 계속 유효한지에
의존하지 않기 때문입니다. 엔드포인트가 없는 호스트에는 이 자산 자체가
없습니다.
[bootroot 내부 registrar 자격증명](https://github.com/aicers/bootroot/blob/main/docs/reference/registrar-internal-credential.md)을
참고하세요.

같은 호스트에서 전체 모드는 registrar 엔드포인트 자체도 함께 옮겨서,
엔드포인트가 회전 내내 핀을 가진 호출자에게 계속 응답하도록 합니다.

- Phase 0은 `registrar-internal/agent.toml`에서 `[registrar_endpoint]
  client_cert_path`를 읽고 그 옆의 엔드포인트 pin 파일
  `registrar-endpoint-anchors.sha256`을 찾습니다. 그 키(또는 나머지 세
  `[registrar_endpoint]` 자료 경로)가 설정되지 않았거나, pin 파일이
  없거나 해석되지 않거나, pin 파일이 이번 실행이 기준으로 삼을 수 있는
  CA fingerprint를 하나도 담고 있지 않으면 백업이나 생성 전에 회전을
  거부합니다. 기준 fingerprint는 새 회전에서는 현재 루트 또는 중간 CA,
  Phase 3가 기록되기 전에 재개된 회전에서는 기존 것, Phase 3부터는 신규
  것입니다. 회전은 pin 파일을 새로 만들지 않습니다. 새 회전에서 Phase
  0은 현재 registrar 클라이언트 쌍도 점검하고(키가 리프와 짝이 맞는지,
  리프가 유효 기간 안에 있는지, 현재 중간 CA와 루트 아래에서 서명
  검증되는지) Phase 6의 증명을 위해 secrets 디렉터리의
  `registrar-client-retired/`에 root 소유 `0700`으로 보존합니다. 점검을
  통과하지 못한 쌍은 해당 점검을 명시하며 회전을 거부합니다.
- Phase 3은 기존 루트가 pin 파일에 있으면 신규 루트를, 기존 중간 CA가
  있으면 신규 중간 CA를 추가합니다. 주석을 포함한 기존 줄은 순서대로
  유지됩니다.
- Phase 5는 엔드포인트의 서버 리프와 registrar 클라이언트 리프 중 아직
  새 CA 아래에서 검증되지 않는 것을 publication lock 아래에서 삭제한 뒤
  엔드포인트 데몬에 시그널을 한 번 보냅니다. 데몬은 리로드 시 두 리프를
  재발급하고 TLS 설정을 교체합니다. 이 발급이 실패하면 데몬은 이전 TLS
  설정으로 계속 서비스하고 갱신 루프가 빠진 리프의 발급을 다시 시도하므로,
  `rotate ca-key --full`을 다시 실행하면 Phase 5부터 재개하여 데몬에 다시
  시그널을 보냅니다. Phase 5는 디스크의 두 리프와
  엔드포인트 소켓에 대한 실제 연결이 제시하는 체인이 모두 신규 중간 CA와
  루트 아래에서 검증되고, 재발급된 클라이언트 쌍으로 맺은 그 연결이
  수락될 때에만 기록됩니다. 그렇지 않으면 5분 안에 실패하며, 자료가
  재발급되지 않았는지, 엔드포인트가 아직 기존 체인을 제시하는지,
  엔드포인트가 재발급된 클라이언트 쌍을 거부하는지, 응답한 엔드포인트가
  없는지를 알려줍니다. 회전은 `registrar
  capabilities`가 보고하는 소켓에 연결하며, 엔드포인트가 다른 peer를
  거부하므로 엔드포인트 데몬과 같은 uid(root)로 실행해야 합니다.
- Phase 6은 두 surface 리프 중 하나라도 없거나 신규 중간 CA와 루트
  아래에서 서명 검증되지 않으면 `--force` 없이는 진행하지 않고, 해당
  리프를 `[registrar_endpoint]` 키 이름으로 알려줍니다. trust를 축소하기
  전에 보존된 이전 클라이언트 쌍으로 엔드포인트에 연결해 수락되는지
  확인합니다. 축소한 뒤에는 현재 클라이언트 쌍이 수락되고 이전 쌍이
  거부될 때까지 기다린 다음에야 pin 파일에서 기존 루트와 중간 CA를
  제거하며, 신규 대응 항목이 없는 기존 항목은 절대 제거하지 않습니다.
  이전 쌍을 쓸 수 없으면(재개된 회전에서 없거나, 만료되었거나, 점검을
  통과하지 못하면) `--force` 없이는 Phase 6이 실패합니다. `--force`는
  경고와 함께 거부 증명만 면제하며, 현재 쌍 연결 확인은 여전히
  필요합니다.
- `--skip finalize`는 Phase 7을 실행하지 않고 Phase 5가 기록되면
  멈춥니다. `rotation-state.json`과 `registrar-client-retired/`는
  보존되고 pin 파일은 확장된 상태로 남으며, `rotate ca-key --full`을
  다시 실행하면 Phase 6부터 재개합니다. `--skip reissue`도 함께 주면
  Phase 5는 기록되지 않으므로, Phase 4가 기록되면 멈추고 다시 실행하면
  Phase 5부터 재개합니다. 재개된 실행은 자신의 OpenBao
  연결에 지금 디스크에 있는 CA 인증서(신규 세대)만 신뢰하므로, OpenBao
  리스너의 TLS 인증서를 이 CA가 발급했다면 재개하기 전에 `bootroot rotate
  infra-cert`로 신규 CA 아래에서 다시 발급하세요. Phase 7은 `--cleanup`
  여부와 관계없이 `registrar-client-retired/`를 삭제합니다.

##### step-ca 전환 전 일시 중지 {#pausing-before-step-ca-switches}

`--pause-before-step-ca`는 전체 회전의 새 세대를 스테이징하고, step-ca가
새 루트로 발급을 시작하기 전인 Phase 3 이후에 멈춥니다. 그래서 새 루트를
자체 일정에 따라 채택하는 시스템에 먼저 전달할 수 있습니다. 이 옵션은
`--full`과 함께일 때만 유효하며 `--skip`, `--force`, `--cleanup`과 함께
쓸 수 없습니다. 그 밖의 조합은 인자 오류이며 아무것도 바꾸지 않습니다.

- Phase 2는 새 세대를 스테이징 경로에 만듭니다. 각 파일은 실제 파일과
  같은 디렉터리에 있습니다: `secrets/certs/root_ca.crt.staged`,
  `secrets/secrets/root_ca_key.staged`,
  `secrets/certs/intermediate_ca.crt.staged`,
  `secrets/secrets/intermediate_ca_key.staged`. 새 중간 CA는 스테이징된 새
  루트로 서명됩니다. step-ca의 `ca.json`이 가리키는 유일한 파일인 실제
  파일은 이전 세대를 유지하므로, 회전이 일시 중지된 동안 step-ca가
  재시작되더라도(재부팅, 컨테이너 재시작) 여전히 이전 루트로 발급합니다.
- Phase 3는 다른 전체 회전과 같은 전이 trust를 게시합니다. 새 세대는
  스테이징 경로에서, 이전 세대는 실제 경로에서 읽으므로 일시 중지된 동안
  서비스는 두 세대를 모두 신뢰합니다. PostgreSQL 인증서는 재발급하지
  않으며, Phase 4가 재발급합니다.
- 그런 다음 실행이 멈추고 성공으로 종료합니다. 스테이징된 새 루트 인증서의
  경로, 그 SHA-256 지문(DER 인코딩, 소문자 16진수), PEM 형식의 인증서,
  그리고 회전을 이어서 진행하는 명령 `bootroot rotate ca-key --full`을
  출력합니다.
- 일시 중지된 동안 `rotate ca-key --full --pause-before-step-ca`를 다시
  실행하면 아무것도 바꾸지 않고 같은 출력을 다시 표시합니다. 이 옵션을 주면
  다음 경우에는 아무것도 바꾸기 전에 거부합니다: Phase 4가 이미 시작된
  회전(옵션 없이 `bootroot rotate ca-key --full`로 계속하세요), Phase 4
  이후의 회전(step-ca가 이미 전환됨), 이 옵션 없이 시작된 진행 중 회전.
- 옵션 없이 `bootroot rotate ca-key --full`을 실행하면 회전을 이어서
  진행합니다. 스테이징된 회전의 Phase 4는 다음과 같습니다:
  1. Phase 4가 시작되었다는 사실을 step-ca 컨테이너의 재시작 정책과 함께
     `rotation-state.json`에 기록합니다. 컨테이너가 없는 경우가 아닌 다른
     이유(예: Docker 데몬에 연결할 수 없음)로 `docker inspect`가 실패하면
     아무것도 기록하거나 제거하기 전에 오류로 종료하므로, 읽기에 실패해서
     재시작 정책을 잃는 일은 없습니다.
  2. step-ca 컨테이너를 중지하고 제거합니다
     (`docker compose rm -sf step-ca`). 중지만 한 컨테이너는
     `restart: always` 때문에 호스트나 Docker 데몬이 재시작되면 다시
     올라오지만, 제거된 컨테이너는 그럴 수 없습니다.
  3. 스테이징된 각 파일을 이름 변경(rename)으로 실제 경로에 옮깁니다.
     순서는 루트 인증서, 루트 키, 중간 키, 중간 인증서입니다. `.bak`
     백업은 그대로 둡니다.
  4. `state.json` → `infra_certs`에 `postgres` 항목이 있으면 새 중간 CA로
     PostgreSQL 서버 인증서를 발급하고 `SIGHUP`으로 PostgreSQL을
     재로드합니다. step-ca는 `sslmode=verify-full`과 단일 실제 루트로
     PostgreSQL에 연결하므로, step-ca가 시작되기 전에 PostgreSQL이 새 세대
     인증서를 제시해야 합니다. 이 단계는 `step`을 오프라인으로 실행하며
     step-ca가 필요하지 않습니다. 다시 실행하면 디스크의 인증서가 이미 새
     인증서여도 다시 발급하므로, 중단으로 끝내지 못한 키 넘겨주기나 재로드가
     step-ca가 시작되기 전에 마무리됩니다.
  5. 실제 루트와 중간 인증서가 `rotation-state.json`에 기록된 새
     인증서인지, 각 실제 키가 자기 인증서의 키인지, PostgreSQL 인증서가 새
     중간 CA로 발급되었는지 확인합니다. 그런 다음에만
     `docker compose up -d --no-deps step-ca`로 step-ca를 다시 생성합니다.
     이때 `bootroot infra up`이 step-ca에 넘기는 compose 파일(기본 compose
     파일, 그리고 `state.json`에 `stepca_bind_addr`가 기록되어 있으면
     step-ca exposed-port override)을 넘기고, `infra up
     --restart-policy`처럼 `docker update --restart`로 기록된 재시작 정책을
     되돌려 놓습니다. 확인에 실패하면 step-ca를 시작하지 않고 오류로
     종료합니다.

  나머지(엔드포인트 호스트에서 Phase 4 뒤에 오는 registrar-internal 단계와
  Phase 5~7)는 다른 전체 회전과 같습니다. Phase 4의 각 단계는 반복해도
  안전하므로, Phase 4 도중 어디에서 중단되었든 `bootroot rotate ca-key
  --full`을 다시 실행하면 Phase 4와 회전을 마칩니다.
  스테이징된 회전이 진행 중인 동안 `rotate ca-key`는 자신의 OpenBao 연결에
  실제 경로, 스테이징 경로, 백업(`.bak`)의 CA 인증서를 모두 신뢰하므로,
  마지막 이동 뒤에 다시 실행해도 이전 세대가 발급한 TLS 인증서를 쓰는
  OpenBao 리스너에 연결할 수 있습니다.
- Phase 4가 step-ca 컨테이너를 제거한 뒤 다시 시작하기 전에 중단되면,
  `bootroot rotate ca-key --full`을 다시 실행해 마칠 때까지 step-ca는 없는
  상태로 남고 인증서가 발급되지 않습니다.
- 그 사이에 bootroot 스택에서 `docker compose up`이나 `bootroot infra up`을
  실행하면 step-ca가 다시 생성됩니다. step-ca는 스택의 기본 서비스이고,
  `lan`과 `public` 프로필의 `prometheus`가 `depends_on: step-ca`를 갖기
  때문입니다. 파일을 옮기는 순서가 그런 step-ca가 할 수 있는 일을
  제한합니다. 마지막 이동 전에는 이전 중간 인증서와 이전 키를 보고 이전
  세대로 발급하거나, 새 중간 키와 이전 중간 인증서를 보고 시작하지 못하거나
  검증 가능한 인증서를 만들지 못합니다. 새 세대로 발급하는 것은 마지막
  이동이 끝난 뒤에만 가능합니다. `bootroot rotate ca-key --full`을 다시
  실행하면 그 컨테이너를 다시 제거하고 마칩니다.
- 일시 중지된 회전을 `--pause-before-step-ca`가 추가된 릴리스보다 오래된
  bootroot로 이어서 진행하는 것은 지원하지 않습니다.

Clumit Endpoint 엔드포인트가 있을 때 루트 회전은 다음 순서로 진행합니다.

1. `bootroot rotate ca-key --full --pause-before-step-ca`를 실행합니다.
2. 출력된 새 루트 PEM을 aice-web-next의 루트 회전 화면에 붙여 넣고, 그곳의
   지문이 bootroot가 출력한 지문과 일치하는지 확인합니다.
3. aice-web-next가 두 루트를 모두 담은 주소 문서를 배포하게 하고, 그곳에서
   채택 비율을 지켜봅니다.
4. `bootroot rotate ca-key --full`을 실행해 이어서 진행합니다. 그때까지 새
   루트를 채택하지 않은 엔드포인트는 다시 설치해야 합니다.
5. 회전이 끝나면 aice-web-next에서 이전 루트를 제거합니다.

운영 가이드의
[Clumit Endpoint를 위한 전체 CA 회전 일시 중지](operations.md#pausing-a-full-ca-rotation-for-clumit-endpoint)에서
이 절차를 설명합니다.

입력:

- `--full`: 루트 + 중간 CA 키 모두 교체(기본: 중간 CA만)
- `--skip <phase,...>`: 선택 단계 건너뛰기(쉼표 구분).
  값: `reissue`(Phase 5 — 서비스 인증서 재발급),
  `finalize`(Phase 6 — trust 확정)
- `--force`: 미이전 서비스가 있어도 Phase 6 강제 실행. 미이전 서비스는
  인증서가 새 중간 CA를 발급자로 명시하지 않거나 그 중간 CA의 키로
  서명되지 않은 서비스입니다
- `--cleanup`: 완료 시 백업 파일 삭제(Phase 7)
- `--pause-before-step-ca`: 새 세대를 스테이징 경로에 만들고, step-ca가 새
  루트로 전환되기 전인 Phase 3 이후에 멈춥니다. `--full`이 필요하며
  `--skip`, `--force`, `--cleanup`과 함께 쓸 수 없습니다.
  [step-ca 전환 전 일시 중지](#pausing-before-step-ca-switches) 참고
- `--registrar-socket-unit <path>`: registrar 엔드포인트의
  `ListenStream=`을 읽을 소켓 유닛. `registrar capabilities
  --socket-unit`과 똑같이 동작하며, registrar 엔드포인트 호스트의 전체
  모드에서만 사용합니다.

#### `rotate openbao-recovery`

OpenBao 복구 자격증명을 수동으로 회전합니다. 이 작업은 자동 실행되지
않으며 운영자가 명시적으로 실행해야 합니다.

- `--rotate-unseal-keys`: 인증된 루트 키 회전 API(`sys/rotate/root`)로
  언실 키 회전
- `--rotate-root-token`: 새 루트 토큰 생성
- `--unseal-key`: 기존 언실 키(반복 지정 가능)
- `--unseal-key-file`: 기존 언실 키 파일(줄바꿈 구분)
- `--output`: 새 자격증명을 파일로 저장(`0600`)
- stdout 요약의 새 root token / unseal keys는 `--show-secrets`를 주지 않으면
  마스킹됩니다

최소 하나의 대상 플래그(`--rotate-unseal-keys` / `--rotate-root-token`)를
반드시 지정해야 합니다. `rotate openbao-recovery`는 AppRole role/role_id/
secret_id를 변경하지 않습니다.

중요 동작:

- `--rotate-unseal-keys`는 기존 언실 키가 필요합니다.
  OpenBao에 설정된 언실 해제 최소 필요 개수만큼 키 조각을
  `--unseal-key`, `--unseal-key-file`, 또는 대화형 입력으로 제공해야 합니다.
- 기존 언실 키를 분실하면 언실 키 회전은 수행할 수 없습니다.
  이 경우 현실적인 복구 경로는 OpenBao 재초기화이며, 결과적으로
  `bootroot init` 재실행과 서비스 재bootstrap이 필요합니다.
- `--rotate-root-token`은 언실 키 입력 없이 실행할 수 있습니다.

#### `rotate registrar-internal-credential`

bootroot 내부 registrar 자격 증명을 교체합니다. 이 자격 증명은 registrar의
`mint`/`deregister` 동사를 실행하기 위해 bootroot 데몬이 `auth/cert`로
OpenBao에 인증할 때 사용하는 클라이언트 인증서로, registrar 엔드포인트를
제공하는 호스트에만 존재합니다. 이 자격 증명을 무인으로 갱신하는 주체는
없습니다. 이 명령과 `bootroot init`, 그리고 전체 `rotate ca-key`의 후속
단계만이 자격 증명을 교체합니다.

중간 CA 키로 새 리프 인증서와 개인 키를 오프라인 서명하고, `auth/cert`
항목의 `certificate`가 그 리프 하나가 되도록 항목을 교체하며, 저장된 루트
지문을 교체하고, 전용 `registrar-internal/agent.toml`의 신뢰 핀과 전용 CA
번들을 기록된 회전 상태가 가리키는 신뢰 상태로 되돌립니다. 전체 CA 회전이
진행 중이면 누적 집합, 그렇지 않으면 최종 집합입니다. 엔드포인트의 인증서
두 개를 주문하는 데 쓰는 지속 ACME 계정 키는 그대로 이어받습니다. 그런 다음
엔드포인트 데몬에 재로드 신호를 보냅니다. 인증 항목을 다시 쓰는 순간부터
이전 리프는 거부됩니다.

`--force`가 없으면 아래 조건이 **모두** 성립할 때에만 해당 호스트를 최신
상태로 보고하고 아무것도 변경하지 않습니다.

1. 자료가 모두 있고 저장된 루트 지문이 현재 루트와 일치합니다.
2. `auth/cert` 항목이 있고 그 `certificate`가 게시된 리프와 정확히
   같습니다. 인증서는 하나이고, `registrar-internal/chain.pem`의 첫 번째
   인증서와 DER이 같아야 합니다.
3. 게시된 리프의 `notAfter`가 30일보다 많이 남아 있습니다.

그렇지 않으면 `--force`를 준 것과 똑같이 동작합니다. 따라서 이 명령만으로
인증 항목이 아직 루트 CA를 신뢰하는 설치를 마이그레이션하고, 루트가 바뀐
뒤의 자격 증명을 복구하고, 만료까지 30일 이내인 리프를 교체합니다. 인증
항목을 읽지 못한 경우는 "최신 상태"가 아니라 오류입니다. 그래서 모든
호스트에서 스크립트로 실행해도 안전합니다.

- `--force`: 세 조건이 모두 성립해도 자격 증명을 교체합니다.

`root` 정책을 가진 OpenBao 토큰이 필요하며, 변경 이전에 토큰 self-lookup으로
확인합니다. AppRole 토큰은 타입이 지정된 오류로 거부됩니다. step-ca 헬퍼
이미지에서 `step certificate create`로 오프라인 서명하므로,
`rotate infra-cert`와 마찬가지로 Docker와 secrets 디렉터리 아래의 중간 CA
인증서, 중간 CA 키, `password.txt`가 필요합니다. ACME 주문은 하지 않습니다.
설치를 다시 실행하지 않고 서비스 자격 증명도 변경하지 않습니다.

중단된 CA 회전, 만료되었거나 만료가 임박한 내부 리프, 유실되거나 부분적으로
기록된 자격 증명이 있을 때, 그리고 인증 항목이 리프에 고정되기 전에 초기화한
설치를 마이그레이션할 때 사용합니다
([bootroot 내부 자격 증명](operations.md#bootroot-내부-자격-증명) 참고).
내부 리프가 만료되었거나 저장된 루트 지문이 현재 루트와 다르면 데몬은
로그인과 쓰기를 전혀 시도하지 않고 즉시 실패하며 이 명령을 안내합니다.

#### `rotate eab-clear`

알려진 모든 EAB KV 경로의 자격증명을 비워서 에이전트가 더 이상
오래되었거나 잘못된 EAB 자료를 사용하지 않도록 합니다. 제거된
`rotate eab`의 후속이며, `--no-eab` 및 EAB 입력 검증으로 닫은 증상의
복구 경로입니다(#588 §3c).

동작:

- `bootroot/agent/eab` 및 `state.json`과 `registrar_binding` 레코드가
  있는 registration id에서 열거된 모든 `bootroot/services/<svc>/eab`
  경로에 빈 `{kid: "", hmac: ""}`을 씁니다(여전히 무차별적인 KV 목록이
  아니라 이 두 기준으로 열거). 둘 다 없는 KV 하위 트리는 비우지 않습니다.
- 전파는 fast-poll의 몫입니다: 각 `bootroot-agent`(로컬 호스트 데몬과
  원격 모두)가 다음 fast-poll 사이클에 비워진 KV 값을 관찰하고 자신의
  `eab.json`을 제거합니다 — 서비스별 프로세스 재시작이나 리로드는
  필요 없습니다.
- 비워진 값은 `--eab-file`과 함께 기동된 에이전트에만 도달합니다
  (`service add` / `bootroot-remote bootstrap`이 출력하는 실행 명령에
  포함되어 있습니다). `--eab-file` 없이는 EAB KV 갱신과
  `rotate eab-clear`가 해당 에이전트에서 조용히 무시됩니다.
- bootroot 내부 registrar 자격 증명을 가진 호스트에서는
  `secrets/registrar-internal/agent.toml`에서 `[eab]` 테이블도
  제거하고(파일의 다른 줄은 그대로 둡니다) registrar 엔드포인트 데몬에
  `SIGHUP`을 보냅니다. 이 데몬은 아무것도 폴링하지 않기 때문입니다.
  `[eab]` 테이블이 없는 파일은 건드리지 않습니다. 이 파일은 root 소유
  `0600`이므로 그런 호스트에서는 명령을 root로 실행해야 합니다. 권한
  없이 실행하면 아무것도 쓰지 않고 해당 파일을 명시하며 거부됩니다.

추가 인자는 없습니다. 글로벌 `--yes`로 확인 프롬프트를 생략할 수
있습니다.

#### `rotate infra-cert`

`state.json`의 `infra_certs`에 등록된 인프라 TLS 인증서를
갱신합니다. 현재 대상은 **OpenBao 서버 TLS** 인증서(`openbao`
항목)와, HTTP-01 responder의 admin API를 TLS로 프로비저닝한 경우
**HTTP-01 admin TLS** 인증서(`bootroot-http01` 항목), 그리고 `bootroot
init`이 compose 파일에서 `postgres` 서비스를 찾은 경우 `SIGHUP`으로
재로드되는 **PostgreSQL 서버 TLS** 인증서(`postgres` 항목)입니다.
갱신 대상은 `infra_certs` 데이터에서 결정되므로 새 항목 종류가
추가되더라도 루프 본문은 바뀌지 않으며, 키별 디스패치 아암만
추가됩니다.

서브커맨드 전용 인자는 없습니다. 글로벌 `--yes`로 확인 프롬프트를
생략할 수 있습니다. `bootroot rotate` 공통 플래그를 모두 받아들이지만
실제 동작에 영향을 주는 것은 `--state-file`, `--compose-file`,
`--secrets-dir`, `--yes`뿐입니다. OpenBao 인증 플래그(`--auth-mode`,
`--root-token` / `--root-token-file`, `--approle-*`), OpenBao 연결
플래그(`--openbao-url`, `--kv-mount`), `--show-secrets`는 받아들이기만
하고 사용되지 않습니다. 이 명령은 **인증된** OpenBao 호출 이전
단계에서 분기됩니다. OpenBao와의 유일한 접점은 `openbao` 인증서
재로드를 검증하기 위한 인증 없는 TLS 핸드셰이크(아래 동작 참조)이며,
토큰·인증 모드·인증된 API 호출을 사용하지 않습니다. `--openbao-url`은
여전히 동작에 영향을 주지 않습니다. 프로브 대상은 플래그가 아니라
`state.json`의 `openbao_url`(즉 `bootroot init`이 기록한 바인딩 유래의
로컬 리스너 URL)에서 읽습니다.

동작:

- `state.json`의 `infra_certs`를 순회합니다. 재발급 경로는 각 항목에서
  `sans`(원래 인증서의 SAN을 재현하기 위함)와 `reload_strategy`(쓰기
  후 컨테이너 갱신용)만을 사용합니다. 항목에 기록된 `cert_path`,
  `key_path`, `renew_before`, `expires_at` 필드는 정보용일 뿐이며,
  새 자료의 기록 위치 결정에는 사용되지 않습니다.
- 항목별 재발급 디스패치 — 기록 위치는 디스패치되는 함수에 의해
  고정되며, 항목의 `cert_path` / `key_path` 값과는 무관합니다:
  - `openbao` → OpenBao 서버 인증서를 새로 발급해
    `<compose-dir>/openbao/tls/server.crt` 및
    `<compose-dir>/openbao/tls/server.key`에 기록합니다. 기록에 앞서
    일회성 root 컨테이너가 `<compose-dir>/openbao/tls`와 그 안의 모든
    파일을 `step` 컨테이너가 실행되는 것과 같은 `uid:gid`, 즉
    `<secrets-dir>`의 소유자로 변경합니다. 이 디렉터리는
    `<secrets-dir>`의 *형제* 경로이므로 운영자가 secrets 트리의
    소유자를 바꾸어도 함께 옮겨가지 않으며, 이 chown이 없으면 소유자
    변경 이후의 재발급이 `open /output/server.key: permission denied`로
    실패합니다. 이 컨테이너는 해당 디렉터리만 마운트하고 `chown -R
    --no-dereference`를 실행하며, 인증서 발급과 동일한
    `smallstep/step-ca` 이미지를 재사용하므로 새로운 이미지 의존이
    없고 소유자가 이미 올바르면 아무 일도 하지 않습니다.
    `<compose-dir>/openbao/tls` 자체가 심볼릭 링크이면 아무것도
    마운트하기 전에 발급을 거부합니다(`Refusing to use a symlink as
    the OpenBao TLS output directory`). 마운트 원본 경로는 최종
    구성요소까지 해석되므로, 이 위치의 링크는 chown과 인증서 기록을
    모두 링크 대상으로 옮기게 됩니다. bootroot는 이 경로를 항상 실제
    디렉터리로만 생성하며, 상위 경로의 심볼릭 링크는 기존과 동일하게
    해석됩니다. `infra install --openbao-user`가 없으면 두 파일은
    `chmod 0644`로 설정되어, 컨테이너 내부의 `openbao` 유저(러너의
    기본 그룹이나 공유 그룹에 속하지 않음)가 "other" 권한 비트로
    파일을 읽을 수 있도록 합니다. 옵션이 있으면 디렉터리는 `0755`,
    `server.crt`는 `0644`, `server.key`는 `0600`으로 설정되고, 그
    디렉터리만 마운트해 `chown --no-dereference`를 실행하는 두 번째
    일회성 root 컨테이너가 키를 `<uid>:0`에게 넘깁니다.
  - `bootroot-http01` → HTTP-01 responder admin API 인증서를 새로
    발급해 `<secrets-dir>/bootroot-http01/tls/server.crt` 및
    `<secrets-dir>/bootroot-http01/tls/server.key`에 기록합니다.
    두 파일 모두 기록 후 `chmod 0600`이 적용됩니다.
  - `postgres` → PostgreSQL 서버 인증서를, 항목의 기록과 상관없이 `postgres`를
    유일한 SAN으로 하고 leaf 뒤에 중간 CA를 묶어 새로 발급해
    `<compose-dir>/postgres/tls/server.crt` 및
    `<compose-dir>/postgres/tls/server.key`에 기록합니다. 기록 전에 일회용
    root 컨테이너가 `openbao`와 마찬가지로 `<compose-dir>/postgres/tls`와 그
    안의 모든 항목을 `<secrets-dir>` 소유자로 chown합니다. 이전 발급이 키를
    서버의 uid 소유로 남겼고 `step`이 이를 덮어써야 하기 때문입니다. 이 경로의
    심볼릭 링크도 같은 방식으로 거부됩니다(`PostgreSQL TLS 출력 디렉터리가
    심볼릭 링크이므로 사용을 거부합니다`). 이후 디렉터리는 `0755`, `server.crt`는
    `0644`, `server.key`는 `0600`이 되고, 이 디렉터리만 마운트한 마지막 일회용
    root 컨테이너가 키에 `chown --no-dereference 999:0`을 실행해 PostgreSQL
    이미지의 `postgres` 유저에게 넘깁니다. `.env`에
    `BOOTROOT_POSTGRES_USER`가 기록되어 있으면(`infra install
    --postgres-user`) `chown --no-dereference <uid>:0`을 실행해 그 uid에게
    넘깁니다.
- 항목별 재발급이 성공하면 해당 항목의 `issued_at`이 갱신되고,
  재로드 전략이 실행되어 영향 받는 컨테이너가 새 자료를 인식하도록
  합니다. 알려진 인프라 인증서 키에 대해서는 기록된 항목을 신뢰하지
  않고 코드에서 실효 전략을 결정하며, 결정된 값을 항목에 다시 기록해
  오래된 기록이 한 번의 실행으로 수렴하도록 합니다:
  - `openbao` → `ContainerSignal` → `docker kill -s SIGHUP
    <container>`. 이 항목에 대해서는 재시작을 절대 실행하지 않습니다.
    기본 Shamir 봉인에서 재시작은 OpenBao를 다시 **봉인된** 상태로
    되돌리고 rotate 경로는 봉인을 해제하지 않으므로, 대신 `SIGHUP`로
    리스너 인증서를 제자리에서 재로드합니다. 기존 `state.json`에 아직
    `ContainerRestart`가 남아 있어도 이를 무시하고 시그널로
    정규화합니다.
  - `bootroot-http01` (HTTP-01 admin) → `ContainerSignal` → `docker
    kill -s SIGHUP <container>`
  - `postgres` → `ContainerSignal` → `docker kill -s SIGHUP
    <instance>-postgres`. PostgreSQL은 인증서 파일을 다시 읽고 열린 세션을
    유지합니다.
- `openbao` 컨테이너에 시그널을 보낸 뒤, 명령은 교체가 실제로
  적용되었는지 검증합니다. state에 기록된 OpenBao 리스너로 인증 없는
  TLS 연결을 열어 리스너가 제시하는 leaf 인증서를 읽고, 방금 기록한
  인증서 파일의 SHA-256 지문과 비교합니다. 재로드 지연을 흡수하기
  위해 제한된 기한 내에서 재시도합니다. 기한이 지나도 제공되는 leaf가
  여전히 다르거나 리스너에 연결할 수 없으면, 항목 이름을 포함하고 두
  경우를 구분하는 메시지와 함께 실패합니다. 이 검증은 `openbao`
  항목에만 적용되며, `bootroot-http01`과 `postgres` 항목에는 재로드
  후 검증이 없습니다.
- 모든 항목 처리가 끝나면 갱신된 `infra_certs` 맵을 `state.json`에
  다시 저장합니다.

무동작(no-op) 조건:

- `infra_certs`가 비어 있는 경우, "항목 없음" 메시지를 출력하고
  프롬프트 없이 0으로 종료합니다.

실패 조건:

- `state.json` 누락 — 공통 rotate 진입 단계에서 서브커맨드 디스패치
  이전에 실패 처리됩니다.
- 항목 재발급 중 로컬 CA 서명 실패. 두 디스패치 분기 모두 로컬
  step-ca 중간 인증서(`--ca`, `--ca-key`, `--ca-password-file`)에
  대해 `docker ... step certificate create`를 실행합니다 — ACME가
  **아닙니다**. `step certificate create` docker 호출 실패(예:
  step-ca 이미지 없음, 중간 cert/key 경로 읽기 실패, 패스워드 파일
  불일치)로 나타납니다.
- 위에 명시된 고정 출력 경로에 대한 파일 쓰기/권한 실패(새 cert/key
  파일의 기록 또는 그 뒤의 `chmod` 단계).
- 재시작/시그널 단계 실패(대상 컨테이너 미실행, 시그널 전달 실패
  등). 재발급 디스패치는 영향 받은 항목 이름으로 감싸여 있어 발급/
  쓰기 단계 실패는 항목 이름을 포함하지만, 이어지는 재시작/시그널
  단계는 항목 이름으로 감싸지지 않아 영향 받은 컨테이너와 시그널/
  재시작 동작만을 식별합니다. 두 경우 모두 원인을 해소한 뒤 다시
  실행할 수 있습니다.
- OpenBao 재로드 검증 실패(`openbao` 항목에만 해당). 시그널 이후에도
  제한된 기한이 만료될 때까지 제공되는 leaf가 방금 기록한 인증서와
  다르거나, 리스너에 아예 연결할 수 없는 경우입니다. 두 경우는 항목
  이름을 포함한 서로 구분되는 실무적 메시지로 나타납니다. 이 실패는
  루프 종료 시점의 state 저장 이전에 중단되므로, 해당 실행에서는
  `state.json`이 기록되지 않은 채로 남습니다.
- state 내부 불일치: `openbao` 항목은 존재하지만 `state.json`의
  `openbao_url`이 사용할 수 있는 `https` URL이 아닌 경우. 검증을 조용히
  건너뛰지 않고 명령이 실패합니다.

예시:

```bash
bootroot rotate infra-cert
bootroot rotate infra-cert --yes
```

### 회전 시크릿 쓰기 대상

아래 3개 서브커맨드는 OpenBao만 갱신하지 않고, 로컬 런타임 파일도 함께
갱신합니다.

#### `rotate stepca-password`

OpenBao KV: `bootroot/stepca/password`  
로컬 파일: `secrets/password.txt`

#### `rotate db`

OpenBao KV: `bootroot/stepca/db`  
로컬 파일: `secrets/config/ca.json` (`db.dataSource`)

#### `rotate responder-hmac`

OpenBao KV: `bootroot/responder/hmac`  
로컬 파일: `secrets/responder/responder.toml` (`hmac_secret`)  
로컬 파일: `secrets/registrar-internal/agent.toml`
(`[acme] http_responder_hmac`, bootroot 내부 자격 증명 호스트에만 해당)

값을 명시하지 않으면(`--new-password`, `--db-password`, `--hmac`) bootroot가
새 랜덤 값을 생성합니다.

### 로컬 파일 갱신이 필요한 이유

- `step-ca` 키 암호는 비대화형 운영에서 `--password-file`로 소비되므로
  `password.txt` 갱신이 필요합니다.
- `step crypto change-pass`는 기본 동작에서 `/dev/tty`를 통해 overwrite 확인을
  받으려 하므로, 컨테이너 기반 비대화형 실행에서는 bootroot가 `-f`를 사용해
  TTY 할당 오류를 방지합니다.
- `step-ca` DB 연결 정보는 `ca.json`의 `db.dataSource`를 읽으므로, DSN 변경을
  해당 파일에 반영해야 런타임에 적용됩니다.
- responder는 설정 파일의 `hmac_secret` 값을 읽습니다.

즉 회전 값의 소스 오브 트루스는 OpenBao로 유지하되, 현재 런타임 소비 모델상
로컬 파일 반영이 필요합니다.

### 로컬 시크릿 파일 보안 요건

이 모델에서 파일 기반 시크릿 저장은 아래 최소 요건을 만족할 때 허용됩니다.

- 시크릿 파일 권한: `0600`
- 시크릿 디렉터리 권한: `0700`
- 최소 권한 계정 소유권 유지
- 로그/출력/백업으로 시크릿 유출 방지

리스크가 0은 아닙니다. 호스트 침해 시 로컬 시크릿 파일이 노출될 수 있습니다.

### 출력

- 회전 요약(수정된 파일 경로/설정 목록)
- 필요한 재시작/리로드 안내(step-ca 재시작, responder 리로드 등)
- AppRole secret_id 회전 시 AppRole 로그인 점검 결과(`--infra` 대상은
  일치하는 인프라 OpenBao Agent 재시작 포함)

### 실패 조건

다음 조건이면 실패로 판정합니다.

- `state.json` 누락 또는 파싱 실패
- OpenBao 연결/헬스 체크 실패
- 런타임 인증 누락 또는 인증 실패(root token 또는 AppRole)
- step-ca 비밀번호 회전 시 키/비밀번호 파일 누락
- DB 회전 시 관리자 DSN 누락 또는 DB 프로비저닝 실패
- responder 설정 파일 쓰기 실패 또는 리로드 실패
- OpenBao 복구 자격증명(언실 키/루트 토큰) 회전 실패
- AppRole 대상 서비스 미등록 또는 secret_id 갱신 실패

## bootroot monitoring

로컬 모니터링 스택(Prometheus + Grafana)을 관리합니다.
`docker-compose.yml`의 프로필을 사용해 LAN/공개 모드를 분리합니다.

지원 서브커맨드:

- `monitoring up`
- `monitoring status`
- `monitoring down`

### 프로필

- `lan`: Grafana 바인딩 주소는 `GRAFANA_LAN_BIND_ADDR`(기본 `127.0.0.1`)  
  기본값은 **로컬호스트 전용**이라 같은 머신에서만 접속 가능합니다.  
  여기서 LAN IP는 **같은 머신이 가진 IP 중 사설망 인터페이스의 주소**를 뜻합니다  
  (예: `192.168.x.x`, `10.x.x.x`).  
  `GRAFANA_LAN_BIND_ADDR`를 LAN IP로 지정하면 **해당 사설망 대역에서만 접속**되며  
  외부 인터넷에서는 접근할 수 없습니다(별도 라우팅/포트포워딩이 없는 전제).
- `public`: Grafana 바인딩 주소는 `0.0.0.0`  
  **모든 인터페이스에서 접속 가능**하며, 동일 LAN뿐 아니라 외부에서도 접근됩니다.
  접속 URL: `http://<공인-IP>:3000`

### `monitoring up`

선택한 프로필로 Prometheus와 Grafana를 기동합니다.

입력:

- `--compose-file`: compose 파일 경로 (기본값 `docker-compose.yml`)
- `--profile`: `lan` 또는 `public` (기본 `lan`)
- `--grafana-admin-password`: Grafana 관리자 비밀번호를 **최초 기동 시** 설정
  (환경 변수: `GRAFANA_ADMIN_PASSWORD`)

동작:

- 이미 실행 중이면 메시지를 출력하고 종료합니다.
- 비밀번호는 Grafana DB에 저장되므로, 최초 기동 이후에는 변경되지 않습니다.

접속 URL:

- `lan`: `http://<LAN-IP>:3000` (기본값이면 `http://127.0.0.1:3000`)
- `public`: `http://<공인-IP>:3000`

### `monitoring status`

모니터링 서비스 상태와 Grafana 접근 정보를 출력합니다.

출력:

- Prometheus/Grafana 상태/헬스
- Grafana 접속 URL(프로필 + `GRAFANA_LAN_BIND_ADDR` 기준)
- 관리자 비밀번호 상태:
  - `기본값(admin)`, `설정됨`, `알 수 없음`

비고:

- 실행 중인 프로필을 자동 감지합니다. `--profile`은 받지 않습니다.
- `--compose-file`로 대상 compose 파일 경로를 지정할 수 있습니다
  (기본값 `docker-compose.yml`).

### `monitoring down`

모니터링 컨테이너를 중지/삭제합니다(infra에는 영향 없음).

입력:

- `--compose-file`: compose 파일 경로 (기본값 `docker-compose.yml`)
- `--reset-grafana-admin-password`: Grafana 데이터 볼륨을 삭제하여
  다음 `monitoring up`에서 비밀번호를 다시 적용할 수 있게 합니다.

비고:

- 실행 중인 프로필을 자동 감지합니다. `--profile`은 받지 않습니다.

## bootroot ca update

초기 설치 이후 step-ca ACME provisioner의 `defaultTLSCertDuration`
값을 변경합니다. `ca.json.ctmpl`(이후 OpenBao Agent 렌더 주기에도
유지되도록)과 `ca.json`(다음 렌더 전까지 즉시 반영되도록)을 모두
패치합니다.

### 입력

- `--secrets-dir`: 시크릿 디렉터리 (기본값 `secrets`)
- `--stepca-provisioner`: 대상 ACME provisioner 이름
  (기본값 `acme`)
- `--cert-duration`: 새 `defaultTLSCertDuration` 값
  (예: `24h`, `48h`). 필수.

  `cert-duration`은 데몬의 기본 `renew_before`(16h)보다 엄격히 커야
  하며, 그렇지 않으면 새로 발급된 모든 인증서가 즉시 갱신 대상으로
  표시되고 명령이 검증에 실패합니다. `bootroot init`이 적용하는 것과
  동일한 보수적 가드레일입니다. 제어 노드는 `agent.toml`을 참조하지
  않으므로, 각 agent의 `renew_before`와의 정합성 보장은 여전히
  운영자의 책임입니다.

### 동작

- 입력 값을 파싱/검증합니다.
- `--stepca-provisioner`로 지정된 이름의 ACME provisioner에만
  `ca.json.ctmpl`과 `ca.json` 양쪽에서 `claims.defaultTLSCertDuration`을
  기록합니다. 동일한 이름의 ACME provisioner가 없으면 실패합니다.
- 변경을 step-ca가 반영하려면 `bootroot ca restart`를 실행해야
  함을 안내합니다.

### 예시

```bash
bootroot ca update --cert-duration 48h
bootroot ca restart
```

## bootroot ca restart

Docker Compose를 통해 step-ca 컨테이너를 재시작해 업데이트된
`ca.json`이 반영되도록 합니다. `step-ca` 서비스만 재시작하고 다른
스택 구성 요소에는 영향을 주지 않습니다. 재시작 이후 컨테이너 상태를
폴링하며, 30초 이내에 `running` 상태로 복귀하지 않으면 오류를
반환합니다.

### 입력

- `--compose-file`: compose 파일 경로 (기본값 `docker-compose.yml`)

### 예시

```bash
bootroot ca restart
```

## bootroot clean

로컬 환경을 완전히 정리해 처음부터 다시 시작할 수 있게 합니다.
컨테이너를 중지하고, 볼륨을 삭제하고, 생성된 시크릿,
`postgres/`(PostgreSQL 서버 인증서와 키, `pg_hba.conf`), state, `.env`를
제거합니다.
정리 후 `bootroot infra install`과 `bootroot init`을 다시
실행하면 됩니다.

### 입력

- `--compose-file`: compose 파일 경로 (기본값 `docker-compose.yml`)
- `--yes` / `-y`: 확인 프롬프트 생략
- `--openbao-only`: `bootroot-openbao` 컨테이너와 해당 볼륨만
  제거합니다. `bootroot-postgres`, `bootroot-http01`, `bootroot-ca`,
  `secrets/`, `postgres/`, `state.json`, `.env`는 그대로 유지됩니다.
  OpenBao 상태만
  손상된 경우(예: 부분 init 실패 후) 사용합니다(#588 §5).

### 동작

- `docker compose down -v --remove-orphans` 실행
- `secrets/`, `postgres/`, `state.json`, `.env` 삭제, 선택적으로 `certs/` 삭제
- 파괴적 작업 전 확인 프롬프트 표시(`--yes` 미사용 시)
- `--openbao-only` 사용 시 `openbao` compose 서비스만 중지·제거하고
  볼륨을 삭제합니다. 다른 서비스는 계속 실행되며 디스크 상태도
  보존됩니다.

### 예시

```bash
bootroot clean
```

애플리케이션 DB 또는 step-ca 상태를 잃지 않고 부분 init 상태에서
복구:

```bash
bootroot clean --openbao-only --yes
```

## bootroot reinit

부분 init된 OpenBao 상태를 원자적으로 복구합니다. OpenBao 소유 상태만
지우고, 기존 `infra up` 경로로 OpenBao를 다시 기동한 뒤, 표준 init 흐름을
**reinit 모드**로 다시 실행합니다 (step-ca CA 자료와 `password.txt`는
보존되며, 기록된 non-loopback 바인드 의도와 이미 보존된 파일에 대한
덮어쓰기 프롬프트는 발생하지 않습니다).

다음 상황에서는 `init` 대신 `reinit`을 사용하세요.

- 이전 `bootroot init`이 OpenBao 초기화 이후, 루트 토큰을 사용 가능한
  형태로 저장하기 전에 실패한 경우 (부분 init 함정).
- 작업 디렉터리를 `rsync`로 다른 호스트에 복사했고 대상 측의 오래된
  `state.json`이 새 호스트의 비어 있는 OpenBao 볼륨과 충돌하는 경우.
- 이미 `bootroot clean --openbao-only`를 실행했지만, 이후
  `bootroot init`이 실행 중인 OpenBao에 도달하지 못해 막힌 경우.

`reinit`은 **compose로 관리되는 로컬 OpenBao**에서만 동작합니다.
외부/공유 OpenBao 인스턴스는 거부됩니다 — 해당 경우에는 운영자 런북을
사용하세요.

### 입력

- `--openbao-allow-classical-key-exchange`: 명시적인 `--openbao-url`처럼
  거부됩니다. reinit은 compose로 관리되는 로컬 OpenBao에서만 동작합니다.
- `--openbao-url`: CLI 기본값(`http://localhost:8200`)에 고정해야
  합니다. 다른 값은 어떤 파괴적 동작이 시작되기 전에 거부됩니다.
  `reinit`은 compose로 관리되는 로컬 OpenBao에서만 동작하므로,
  임의의 URL을 허용하면 reinit이 로컬 상태를 wipe한 뒤 외부 엔드포인트를
  대상으로 동작할 수 있기 때문입니다. 합법적인 non-loopback 복구는 이
  플래그가 필요하지 않습니다 — 두 번째 init 패스의 URL은 스냅샷된
  `openbao_bind_addr`에서 자동으로 파생됩니다.
- `--kv-mount`: KV 마운트 경로 (기본값 `secret`)
- `--secrets-dir`: 시크릿 디렉터리 (기본값 `secrets`)
- `--compose-file`: docker-compose.yml 경로 (기본값
  `docker-compose.yml`)
- `--yes` / `-y`: 확인 프롬프트 건너뛰기. 비대화형으로 실행되며 새로
  생성된 unseal 키가 `secrets/openbao/unseal-keys.txt`에 자동 저장됩니다
  (모드 `0600`)
- `--root-token-output <path>` *(옵트인)*: 새로 발급된 루트 토큰을 제한된
  권한(`0600`)으로 `<path>`에 기록합니다. 개발/테스트 또는 임시 자동화
  용도로만 사용하세요 — 영구적인 루트 토큰 파일은 **프로덕션 환경에
  권장되지 않습니다**. 경로는 파괴적 동작이 시작되기 전에 사전 검증되며,
  경로가 디렉터리이거나, 기존 파일이 현재 프로세스에서 쓰기 불가능한
  경우(예: 모드 `0400`), 또는 상위 디렉터리가 새 파일을 받아들이지
  못하는 경우 reinit이 시작되지 않습니다. 따라서 잘못된 경로로 인해
  OpenBao가 초기화된 후 토큰 저장이 실패하는 상황이 발생하지 않습니다.
  토큰 파일은 stage-then-rename 방식으로 기록됩니다: 목적지와 같은
  디렉터리에 `0600`으로 생성된 임시 파일에 토큰을 쓰고 flush한 뒤
  목적지로 `rename`하며, rename 이후 상위 디렉터리도 flush합니다.
  따라서 새로 발급된 루트 토큰이 프로세스 umask 기본 권한으로
  노출되는 순간이 없고, 목적지 이름이 일부만 기록된 토큰을 가리키는
  순간도 없으며, 공개된 파일은 전원 손실에도 살아남습니다 — reinit이
  다시 발급해 주지 않는 자격증명의 유일한 사본이기 때문입니다. 기존
  대상이 있으면 그 안에 남아 있는 이전 토큰을 위해 먼저 `0600`으로
  좁힙니다. 대상이 일반 파일을 가리키는 심볼릭 링크인 경우도 계속
  지원됩니다: 링크를 해석해 그 대상 파일에 토큰을 기록하므로, rename은
  링크가 아니라 사전 검사가 판정한 파일을 교체합니다. 링크가 서로를
  가리키며 순환하는 경우에는 기록할 대상 파일 자체가 없으므로 사전
  검사가 해당 경로를 거부합니다 — 이전의 truncate 방식이 wipe 이후에
  `ELOOP`으로 실패하던 지점을, wipe 이전으로 옮긴 것입니다. init 이후 쓰기가
  그래도
  실패하면(예: 디스크 가득) 새로 발급된 토큰을 stderr에 마스킹
  없이(`ROOT_TOKEN=` 접두사) 출력하여 잃어버리지 않도록 합니다.
- `--enable <features>` / `--skip <phases>` / `--no-eab`:
  `init`으로 그대로 전달됩니다. 단, `db-provision`은 보존된
  `secrets/config/ca.json` 런타임 DSN이 발견되면 no-op으로 동작합니다.
  해당 DSN이 권위 있는 자격증명(이전 init에서 PostgreSQL 역할의
  비밀번호가 이 값으로 회전됨)이므로 재provisioning을 수행하면
  `ALTER ROLE`이 이미 정상인 자격증명을 `db-provision`이 합성한
  값으로 회전시켜 다음 rotate 주기를 망가뜨립니다. 보존된 DSN은 두
  번째 init 패스로 주입되어 새로 재초기화된 OpenBao KV에 그대로
  기록됩니다. `ca.json`이 없는 경우(rsync 복제 경로 또는
  `update_ca_json_with_backup` 실행 전에 중단된 부분 init),
  `db-provision`은 `init`에서와 동일하게 동작합니다.
- `--summary-json <path>`: `init`으로 그대로 전달되며, 파괴적 동작
  시작 전에 사전 검증됩니다. 경로가 디렉터리이거나, 기존 파일이 쓰기
  불가능하거나, 기존 파일이 other-/group-readable 권한(`0o644` 등은
  `chmod 0600` 안내와 함께 거부됨)을 가지거나, 상위 디렉터리가 쓰기
  불가능/생성 불가능한 경우 reinit이 시작되지 않습니다. summary JSON
  에는 새로 발급된 루트 토큰과 unseal key가 포함되므로, 쓰기 불가능한
  대상은 partial-init 트랩을 다른 출력 채널을 통해 재현하게 되고,
  `0600`보다 넓은 권한을 가진 대상은 이전 실행이 남긴 summary — 그
  자체로 자격증명을 담고 있는 파일 — 를 호스트의 모든 사용자에게
  읽히도록 방치한 상태입니다. summary 파일 자체는 루트 토큰 파일과
  동일한 방식으로 기록됩니다: 목적지와 같은 디렉터리의 `0600` 임시
  파일에 기록하고 flush한 뒤 목적지로 `rename`하며, rename 이후 상위
  디렉터리도 flush합니다. 따라서 JSON이 더 넓은 권한으로 디스크에
  머무는 순간도, 목적지 이름이 일부만 기록된 summary를 가리키는
  순간도 없습니다. 기존 대상은 여전히 교체본이 만들어지기 전에
  `0600`으로 좁힙니다 — rename은 새 파일을 공개할 뿐, 그때까지 이전
  파일은 그대로 읽히기 때문입니다.
- `--agent-config <path>`: `init`으로 그대로 전달되며, `init`은 이
  파일에서 `[registrar] audit_store_dir`과 `[registrar_endpoint]
  enabled`를 읽고, 엔드포인트 활성 호스트에서는 두 테이블을 검증하여
  `registrar-internal/agent.toml`에 렌더링합니다. `init`과 동일한 요구
  조건을 가집니다 — `state.json`이 registrar endpoint를 enabled로 기록한
  호스트, 그리고 렌더링된 audit compose 오버라이드를 가진 호스트에서
  필수입니다. reinit은 이 요구 조건, 엔드포인트 테이블의 요구 조건, 활성화
  교차 확인을 **파괴적 동작 시작 전에**
  검사합니다. 두 번째 init 패스에서야 거부하면 OpenBao가 이미 wipe된
  뒤가 되어, reinit이 복구하려는 partial-init 트랩을 그대로 재현하기
  때문입니다. 이 사전 검사는 아무것도 생성·렌더링·삭제하지 않습니다.
  같은 이유로, 렌더링된 audit 오버라이드가 아직 없는 엔드포인트 활성
  호스트도 거부합니다. reinit은 `init`을 다시 실행하기 전에 스택을
  다시 올리는데, 그 bring-up이 init 패스가 아직 쓰지 않은 오버라이드를
  요구하기 때문입니다. 그런 호스트는 reinit 전에 root로 `bootroot init`을
  한 번 실행하세요.
  [공용 감사 저장소](operations.md#공용-감사-저장소)를 참고하세요.
  같은 사전 검사는 `state.json`에 바인드 의도가 기록된 노출 오버라이드를
  bring-up이 읽을 때처럼 하나씩 읽습니다. 없거나, `0.7.0`까지의 릴리스가 쓰던
  `secrets/` 아래 위치에만 있거나, 소유자·모드 검사를 통과하지 못하면 아무것도
  제거하기 전에 reinit을 멈춥니다.

### 동작

- compose 파일이 `openbao` 서비스를 정의하지 않거나 기존
  `bootroot-openbao` 컨테이너의 compose 라벨이 공용 리졸버가 compose
  디렉터리에 대해 반환한 프로젝트(기록된 `BOOTROOT_INSTANCE`, 내보낸
  `COMPOSE_PROJECT_NAME`, 또는 `bootroot` 기본값 — `infra install`의
  "인스턴스 정체성과 Compose 프로젝트" 절 참고)와 일치하지 않으면
  실행을 거부합니다. 리졸버는 컨테이너 자신의
  프로젝트 라벨을 절대 참조하지 않으므로 이 비교는 실제 비교로
  남습니다. 컨테이너가 존재하지만 compose
  라벨(`com.docker.compose.project`, `com.docker.compose.service`) 중
  하나라도 누락된 경우에도 거부합니다 — 해당 컨테이너는 이 설치본의
  compose 프로젝트에 속한다고 증명할 수 없으며,
  `clean --openbao-only` 이후의 stuck 복구 경로로 취급해서는 안
  됩니다.
- 파괴적 동작 전에 `state.json`에서 배포 의도 필드를 스냅샷합니다.
- 스냅샷이 non-default `secrets_dir`을 기록한 경우 (예: 이전 init이
  `--secrets-dir secrets-custom`으로 실행됨), 스냅샷이 CLI 기본값보다
  우선하며 **모든** secrets 트리 작업(산출물 정리, 보존된 `ca.json` DSN
  읽기, 보존된 `password.txt` 조회, 두 번째 init 패스의 `--secrets-dir`,
  재작성되는 `state.json.secrets_dir`)을 주도합니다. 이미 초기화된
  배포를 복구할 때 운영자가 reinit 호출에 `--secrets-dir`을 다시 전달할
  필요가 없습니다.
- 파괴적 동작, 보존 항목, 그리고 스냅샷한 의도 필드(유효 `secrets_dir`,
  OpenBao 바인드/광고, HTTP-01 admin 바인드/광고, `infra_certs` 개수)를
  모두 출력하여 운영자가 확인 전에 복구 대상을 검증할 수 있도록 합니다.
  `--yes`가 없으면 확인을 요청합니다.
- `bootroot-openbao` 컨테이너(그 컨테이너 로그 포함)와 `openbao-data`
  볼륨만 제거합니다 (`postgres-data` 등 다른 named volume은 보존).
- OpenBao 런타임/부트스트랩 산출물만 제거합니다:
  `secrets/openbao/unseal-keys.txt`, 생성된 인프라 OpenBao Agent 설정
  트리 `secrets/openbao/{stepca,responder}`,
  `compose-overrides/docker-compose.openbao-agent.override.yml`,
  서비스별 만료된 AppRole 자격증명 파일
  (`secrets/services/<svc>/{role_id,secret_id,secret_id.wrapped}`).
- step-ca 자료 (`secrets/config/ca.json`,
  `secrets/secrets/root_ca_key`, `secrets/secrets/intermediate_ca_key`),
  `secrets/password.txt`, PostgreSQL 컨테이너/볼륨, `compose-overrides/`의
  `infra install` 노출 오버라이드는 보존됩니다.
- 서비스 레지스트리/AppRole/정책 항목이 비어 있는 상태로 `state.json`을
  다시 작성합니다 (배포 의도 필드만 유지).
- `infra up --services openbao` 경로로 OpenBao를 다시 기동하여 기록된
  non-loopback 바인드 오버라이드가 올바르게 적용되도록 합니다.
- 스냅샷한 `openbao_bind_addr`이 non-loopback인 경우, 두 번째
  `init` 패스는 `http://localhost:8200` 대신 복원된 바인드
  주소(`https://<bind>`)를 타깃합니다. 이렇게 하면 운영자가
  `--openbao-url`을 다시 전달하지 않아도 기동 후 health check가
  TLS가 활성화된 OpenBao에 도달합니다. CLI는 명시적인
  `--openbao-url` 값을 거부하므로, 이 스냅샷 기반 재작성이
  non-loopback init 패스 URL에 대한 유일한 공식 경로입니다.
- reinit 모드로 `init`을 다시 실행합니다 (`secrets/password.txt`가
  존재하면 기존 step-ca 비밀번호 보존, 보존된 파일에 대한 덮어쓰기
  프롬프트 억제, 이전 HMAC이 wipe된 OpenBao KV에 있었으므로 새
  HTTP-01 responder HMAC 자동 생성, EAB 등록 프롬프트 생략 — EAB
  자격증명이 필요한 운영자는 reinit 후 별도로 등록). `secrets/password.txt`
  가 없고 `step ca init`이 기록하는 모든 파일 —
  `secrets/config/ca.json`, `secrets/config/defaults.json`,
  `secrets/certs/root_ca.crt`, `secrets/certs/intermediate_ca.crt`,
  `secrets/secrets/root_ca_key`,
  `secrets/secrets/intermediate_ca_key` — 도 **전부** 없는
  경우(rsync 복제 경로 또는 운영자가 제거함) step-ca 비밀번호도
  비대화형으로 자동 생성되므로 `reinit --yes`가 비밀번호
  프롬프트에서 멈추지 않으며, 새 비밀번호는 두 번째 init 패스가 새로
  만드는 CA 자료를 암호화하기 위해 `secrets/password.txt`에 기록됩니다.
  `secrets/password.txt`는 없지만 위에 나열된 여섯 개 경로 중 어느
  것이라도 디스크에 남아 있는 경우, reinit은 어떤 파괴적 작업도
  수행하기 전에 시작을 거부합니다. 암호화된 CA 키(`root_ca_key` /
  `intermediate_ca_key`)는 원래 비밀번호로 암호화되어 있으므로 새
  비밀번호를 생성하면 `password.txt`가 보존된 CA 키를 해독하지
  못하게 되고, 이후의 `step certificate create --ca-password-file
  /home/step/password.txt` 경로(OpenBao / HTTP-01 TLS 발급)가
  실패합니다. `step ca init`이 기록하는 다른 파일(`config/ca.json`,
  `config/defaults.json`, `certs/root_ca.crt`,
  `certs/intermediate_ca.crt`)도 암호화된 키 자료가 없더라도
  동일하게 차단되어야 합니다. 두 번째 init 패스의 `step ca init`은
  대상 파일 중 하나라도 이미 존재하면 정상적으로 완료되지 못하기
  때문입니다(새 cert/key 파일을 생성한 뒤 TTY 기반 overwrite
  확인에서 비정상 종료) — OpenBao가 이미 wipe된 뒤에 partial-init
  트랩을 재현하게 됩니다. 백업에서 `password.txt`를 복구하거나,
  보존된 모든 step-ca 아티팩트를 제거하여 CA를 새로 빌드하도록 한
  뒤 다시 시도하세요.
- `secrets/config/ca.json`에 보존된 step-ca 런타임 DSN을 읽어 두 번째
  init 패스에 주입하므로, 새로 재초기화된 OpenBao KV에는 보존된
  PostgreSQL 상태와 여전히 일치하는 자격증명이 기록됩니다. 이전에
  `init --enable db-provision`이 실행된 경우 `.env`의
  `POSTGRES_PASSWORD`는 더미 `rotated-use-openbao` 값으로 회전되어 있고
  실제 런타임 비밀번호는 `ca.json`에만 남아 있습니다. 이 주입이 없으면
  env에서 파생된 더미 DSN이 OpenBao KV에 기록되어 step-ca 에이전트가
  더 이상 인증되지 않는 자격증명을 가리키게 됩니다. `ca.json`이 없는
  경우(rsync 복제 경로 또는 `update_ca_json_with_backup` 실행 전에
  중단된 부분 init), reinit은 env 기반 리졸버로 폴백합니다 — 이
  시나리오에서는 `.env`에 실제 비밀번호가 그대로 남아 있습니다.
- 보존된 `ca.json`에서 ACME provisioner 이름과
  `defaultTLSCertDuration`도 함께 읽어 두 번째 init 패스에 적용합니다.
  `bootroot init --stepca-provisioner <custom>`으로 초기화된 배포는
  reinit 후에도 동일한 provisioner 이름을 유지하며(그렇지 않으면
  OpenBao가 이미 wipe된 뒤에 `update_ca_json_with_backup`의 이름 기반
  조회가 `ca.json does not contain an ACME provisioner named "acme"`
  로 실패합니다), 비기본 `--cert-duration`으로 초기화된 배포도 reinit
  마다 기본값으로 되돌아가지 않고 그대로 보존됩니다. `ca.json`이
  없거나 ACME provisioner가 포함되어 있지 않은 경우에만 CLI 기본값으로
  폴백합니다.
- reinit 완료 후 서비스 레지스트리는 비어 있으므로 이전에 등록된 각
  서비스에 대해 `bootroot service add ...`를 다시 실행하세요.

### 예시

부분 init OpenBao 상태에서 비대화형으로 복구하기:

```bash
bootroot reinit --yes
```

새로 발급된 루트 토큰을 임시 자동화용으로 캡처하기 (개발/테스트 전용 —
프로덕션 환경에 권장되지 않음):

```bash
bootroot reinit --yes --root-token-output ./.root.token
```

## bootroot openbao save-unseal-keys

OpenBao 언실 키를 대화형으로 파일에 저장합니다. 저장된 파일은
`bootroot infra up` 재시작 시 자동 언실에 사용할 수 있습니다
(dev/test 편의 기능).

### 입력

- `--secrets-dir`: 시크릿 디렉터리 (기본값 `secrets`)

### 동작

- 언실 키를 프롬프트로 입력받아 시크릿 디렉터리에 파일로 저장
- 저장된 파일은 `bootroot infra up --openbao-unseal-from-file`에서 사용

### 예시

```bash
bootroot openbao save-unseal-keys
```

## bootroot openbao delete-unseal-keys

이전에 저장한 언실 키 파일을 삭제합니다.

### 입력

- `--secrets-dir`: 시크릿 디렉터리 (기본값 `secrets`)

### 예시

```bash
bootroot openbao delete-unseal-keys
```

## bootroot registrar capabilities

이 빌드가 제공하는 registrar 표면을 보고합니다. 프로비저닝 도구가 bootroot에서
registrar 자격 증명을 발급받을 수 있는 상태인지 판단할 때 사용합니다.

읽기 전용이며 부수 효과가 없습니다. 런타임이 아니라 *표면*을 설명하므로, 이
호스트에서 `[registrar_endpoint] enabled` 설정 여부나 `bootroot-agent` 실행
여부와 관계없이 응답합니다.

### 입력

- `--socket-unit`: systemd 유닛 디렉터리에서 `bootroot-registrar.socket`을 찾는
  대신 `ListenStream=`을 읽어 올 소켓 유닛 경로
- `--json`: 사람이 읽는 요약 대신 기계 판독용 본문 출력

### 출력

`--json`을 주면 stdout에 JSON 객체 하나를 출력합니다.

```json
{
  "api_version": "bootroot.registrar.v1",
  "socket_path": "/run/bootroot/registrar.sock",
  "verbs": ["registrar.issue", "registrar.mint", "registrar.deregister"]
}
```

- `api_version`은 와이어 식별자이며 번역하지 않습니다
- `socket_path`는 설치된 소켓 유닛의 실효 `ListenStream=` 값이며, systemd가
  해석하는 방식 그대로 해석합니다. 유닛 디렉터리는 systemd 자체
  우선순위(`/etc/systemd/system`, `/run/systemd/system`,
  `/usr/local/lib/systemd/system`, `/lib/systemd/system`,
  `/usr/lib/systemd/system`)로 탐색하고, 가장 먼저 발견한 유닛 파일이 그 아래
  유닛들을 가립니다. 그 위에는 systemd가 그 유닛에 적용할 모든 드롭인을 모든
  유닛 디렉터리에서 병합합니다. 유닛 자체의
  `bootroot-registrar.socket.d/*.conf`(`systemctl edit
  bootroot-registrar.socket`이 재정의를 쓰는 곳), 유닛 이름에서 파생되는
  `bootroot-.socket.d/*.conf`, 그리고 호스트의 모든 소켓 유닛에 적용되는
  타입 전역 `socket.d/*.conf`가 여기에 해당합니다. 이름이 같은 드롭인은 하나로
  취급하여 더 구체적인 디렉터리 쪽이 이기며, `/dev/null`을 가리키는 심볼릭 링크
  드롭인은 설정을 더하지 않은 채 아래쪽 동명 드롭인을 가립니다.
  설치된 유닛이 아무 데도 없으면 이 빌드가 포함한 유닛의 `ListenStream=`으로
  답합니다. 엔드포인트 경로를 지정하는 설정 키는 없으며, 데몬은 systemd가
  전달한 디스크립터에서 자신의 경로를 학습합니다.
- `verbs`는 표면이 제공하는 모든 동사를 고정된 순서로 나열합니다

### 실패 조건

- `--socket-unit`이 읽을 수 없는 파일이거나 `[Socket] ListenStream=`이 없는
  유닛을 가리키는 경우
- 설치된 유닛이나 그 드롭인 중 하나를 읽을 수 없는 경우
- 드롭인까지 병합한 뒤에도 설치된 유닛이 아무 경로도 바인딩하지 않는 경우

### 예시

```bash
bootroot registrar capabilities --json
```

## bootroot registrar issue

registrar의 클라이언트 자격 증명
(`001.bootroot-registrar.<host>.<domain>`)을 프로비저닝 도구가 지정한 경로에
발급하고, CA 번들은 인증서 경로의 형제 파일 `ca-bundle.pem`으로 기록합니다.
`bootroot service add --cert-path`와 동일한 배치입니다.

**최초** 자격 증명만 발급합니다. 갱신은 데몬이 자체 bootroot 내부 자격 증명으로
수행하며, 이 명령은 타이머·AppRole·에이전트 프로필을 설치하지 않습니다.

식별자는 아래 구성 요소로부터 bootroot가 직접 조합합니다. 조합된 이름을 받는
플래그는 존재하지 않으므로, 인증서의 식별자와 엔드포인트 검증기가 인식하는
식별자가 어긋날 수 없습니다.

### 입력

- `--host`: bootroot 호스트의 단일 DNS 레이블 (필수) — 조합된 이름이나 FQDN이
  아닙니다
- `--domain`: 배포 도메인 (필수). 레이블 개수와 무관한 접미사입니다
- `--cert-path`: 인증서 출력 경로 (필수)
- `--key-path`: 개인 키 출력 경로 (필수)
- `--secrets-dir`: 시크릿 디렉터리 (기본값 `secrets`)
- `--json`: 사람이 읽는 요약 대신 기계 판독용 본문 출력

ACME 입력(step-ca 디렉터리 URL, 연락 이메일, HTTP-01 응답기 엔드포인트와 HMAC,
계정 EAB)은 `<secrets-dir>` 아래의 렌더링된 bootroot 내부 registrar 설정에서,
신뢰 앵커는 그 옆의 배포 CA 인증서에서 읽습니다. OpenBao 토큰은 필요하지
않습니다.

### 출력

`service add`가 정하는 모드로 파일 세 개를 기록합니다.

| 파일 | 모드 |
| --- | --- |
| `--cert-path` (리프 + 발급자 체인) | `0644` |
| `--key-path` | `0600` |
| `--cert-path` 옆의 `ca-bundle.pem` | `0644` |

`--json`을 주면 stdout에 JSON 객체 하나를 출력합니다.

```json
{
  "api_version": "bootroot.registrar.v1",
  "identity": "001.bootroot-registrar.h1.example.internal",
  "not_after": "2026-10-08T12:00:00.000Z"
}
```

`--json` 없이 실행하면 같은 값 세 개를 담은 현지화된 문장 하나를 출력합니다.
표면 버전 `bootroot.registrar.v1`(와이어 표기 그대로), 조합된 식별자, 그리고
RFC 3339 형식의 리프 만료 시각입니다. 본문을 요청하지 않은 운영자도 어떤 표면
버전이 자격 증명을 발급했는지 알 수 있습니다.

### 동작

- 발급을 시작하기 전에 출력 대상 세 개가 서로 다른 파일인지 확인합니다.
  `--cert-path`와 `--key-path`가 같은 파일을 가리키거나, 둘 중 하나가 인증서
  옆에 만들어지는 `ca-bundle.pem`과 겹치면 거부합니다. 그렇지 않으면 마지막
  기록이 앞선 기록을 덮어쓴 채로 성공을 보고하게 됩니다. 한 파일을 가리키는 두
  표기(`certs/leaf.pem`과 `certs/../certs/leaf.pem`)도 같은 대상으로 봅니다.
  아직 없는 디렉터리도 게시가 직접 만들기 때문에 함께 해석합니다. `/srv/link`가
  `/srv/real`을 가리키는 심볼릭 링크이고 양쪽에 아직 `new/`가 없다면,
  `--cert-path /srv/link/new/registrar.pem`과 `--key-path
  /srv/real/new/registrar.pem`은 결국 같은 파일이 되므로 거부합니다
- 자재는 `--secrets-dir` 아래 스테이징 디렉터리에 발급된 뒤 모든 내용이 준비된
  후에만 게시되므로, 중간에 실패해도 호출자 경로에 반쯤 기록된 쌍이 남지 않습니다
- 게시는 되돌릴 수 있습니다. 첫 파일을 교체하기 전에 대상 세 개의 내용과 권한
  비트와 소유권을 모두 읽어 두고, 중간에 실패하면 이미 교체한 파일을 원래
  내용으로, 원래 권한 비트로, 원래 uid와 gid 소유로 되돌립니다. setuid·setgid·
  sticky 비트는 `chown`이 지우므로 소유권을 되돌린 뒤에 다시 적용합니다. 손으로
  좁혀 둔 인증서가 이 명령이 쓰는 `0644`로 돌아오거나, 다른 계정이 소유하던 키가
  실패한 실행의 소유로 돌아오지 않습니다. 최초 프로비저닝이라 되돌릴 내용이
  없으면 실패한 실행이 만든 파일을 제거합니다. 권한이 없어 `chown`이 거부된
  경우를 포함해 되돌리기까지 실패하면, 직접 확인해야 할 파일 목록을 오류에 담아
  알립니다
- 같은 경로에 게시하는 작업은 데몬의 게시를 포함해 서로 직렬화됩니다. 각 실행은
  기록 대상 디렉터리마다 `.bootroot-registrar-publish.lock` 파일에 배타적
  `flock`을 걸고, 대상을 읽어 두기 전부터 마지막 기록이 끝날 때까지 유지합니다.
  따라서 뒤에 온 쪽은 기다렸다가 앞선 쪽의 결과 위에 세 파일을 통째로 게시하며,
  앞선 쪽의 중간에 끼어들지 않습니다. 데몬도 시작 시 이 쌍을 발급할 때와 갱신할
  때 같은 대상에 같은 잠금을 걸므로, 데몬이 실행 중인 호스트에서 이 명령을
  실행해도 데몬의 인증서와 키 사이에 끼어들지 않고 그 반대도 마찬가지입니다.
  잠금 파일은 내용이 없고 `0600`으로 만들어지며 이후 지우지 않습니다. 잠금은
  프로세스가 끝나면 커널이 해제합니다. 게시에 앞선 발급은 직렬화하지 않습니다.
  발급은 프로세스마다 이름이 다른 스테이징 디렉터리에만 기록하기 때문입니다
- 재실행하면 같은 경로에 재발급하며, 키는 매번 새로 생성됩니다

### 실패 조건

- `--host`가 단일 DNS 레이블이 아니거나 `--domain`이 유효한 DNS 이름이 아닌 경우
- 출력 대상 세 개 중 둘이 같은 파일인 경우
- 출력 대상 이름이 `.bootroot-registrar-publish.lock`인 경우. 이 명령이 기록
  대상 디렉터리마다 거는 게시 잠금 파일의 이름입니다
- 이 호스트에 ACME 입력을 읽어 올 bootroot 내부 registrar 설정이 없는 경우
- 배포 CA 인증서를 읽을 수 없는 경우
- 발급이 실패하거나, 반환된 체인에 고정되지 않은 지문이 포함된 경우

### 예시

```bash
bootroot registrar issue \
  --host h1 --domain example.internal \
  --cert-path /opt/roxyd/registrar/registrar-cert.pem \
  --key-path /opt/roxyd/registrar/registrar-key.pem \
  --json
```

## bootroot-remote (원격 bootstrap 실행 파일)

`bootroot-remote`는 `bootroot service add --delivery-mode remote-bootstrap`로
등록된 서비스를 위한 별도 실행 파일입니다. step-ca가 동작하는 머신의
OpenBao에 저장된 서비스 목표 상태(`secret_id`/`eab`/`responder_hmac`/`trust`)를
원격 서비스 머신에서 1회 bootstrap으로 반영해 `agent.toml` 같은 로컬
파일을 갱신합니다. 초기 bootstrap 이후에는 실행 중인 `bootroot-agent`가
fast-poll 루프로 trust와 `secret_id`를 최신 상태로 유지하며,
`bootroot-remote apply-secret-id`는 호스트의 `secret_id`가 아직 유효할
때만 동작합니다([`secret_id`가 만료된 원격 호스트
복구](operations.md#recovering-a-remote-host-whose-secret_id-expired) 참고).
`bootroot-remote`도 공통 옵션 `--lang`(환경 변수 `BOOTROOT_LANG`)을 지원합니다.

전송 옵션(SSH, Ansible, cloud-init, systemd-credentials), `secret_id` 위생,
`RemoteBootstrapArtifact` 스키마 참조를 포함한 전체 워크스루는
[원격 부트스트랩 운영자 가이드](remote-bootstrap.md)를 참고하세요.

### `bootroot-remote bootstrap`

원격 노드에 서비스 시크릿/설정을 1회 pull+apply합니다.

주요 입력:

- `--artifact <path>`: 부트스트랩 아티팩트 JSON 파일 경로. 지정 시
  아티팩트 값이 개별 CLI 플래그보다 우선합니다. CLI 플래그는 아티팩트에
  없는 필드의 대체 값으로 사용됩니다. 민감한 `wrap_token` 값이 셸 명령줄과 `ps`
  출력에 노출되지 않도록 합니다. 래핑이 활성(기본값)이면
  `bootroot service add`는 `--artifact`를 사용하는 명령 템플릿을
  출력합니다.
  아티팩트에 `wrap_token`과 `wrap_expires_at` 필드가 포함된 경우
  `bootroot-remote`는 `sys/wrapping/unwrap`을 통해 토큰을 언래핑하여
  로그인 흐름 전에 `secret_id`를 얻습니다.
- `--openbao-url`: OpenBao API URL (환경 변수: `OPENBAO_URL`).
  `--artifact` 미지정 시 필수.
- `--kv-mount`: OpenBao KV v2 마운트 경로 (환경 변수: `OPENBAO_KV_MOUNT`)
  (기본값 `secret`)
- `--registration-id`: `--artifact` 미지정 시 필수.
  - `bootroot service add --registration-id`와 같은 경로 안전 규칙을
    따릅니다. 영소문자/숫자/하이픈만 허용하며, 영숫자로 시작하고 끝나야
    하고, 최대 131자입니다.
- `--service-name`: `--artifact` 미지정 시 필수.
  - `bootroot service add`와 같은 단일 DNS label 규칙을 따릅니다.
  - 마찬가지로 `bootroot-`로 시작할 수 없으며(대소문자 구분 없이 비교),
    같은 이유로 별도의 오류 메시지를 냅니다. 이 값은
    `[[profiles]].service_name`이 되어 agent가 요청하는 SAN의 두 번째
    label이 되며, `--artifact` 없이 실행하면 `service add`가 이미 검증한
    artifact가 아니라 명령줄 값이 그대로 쓰입니다.
- `--role-id-path`, `--secret-id-path`, `--eab-file-path`:
  `--artifact` 미지정 시 필수.
- `--agent-config-path`: `--artifact` 미지정 시 필수.
- baseline/profile 입력:
  `--agent-email`, `--agent-server`, `--agent-domain`,
  `--agent-responder-url`, `--profile-hostname`,
  `--profile-instance-id`, `--profile-cert-path`, `--profile-key-path`
  - `--agent-domain`은 점으로 구분된 DNS label들의 DNS 이름이어야 합니다.
  - `--profile-hostname`은 `--service-name`과 같은 단일 DNS label이어야
    합니다.
  - `--profile-instance-id`는 숫자만 허용됩니다. `bootroot service add`가
    생성하는 원격 handoff 명령 템플릿은 이 값을 이미 채워 둡니다.
  - `--profile-cert-path`, `--profile-key-path`는 선택입니다.
    미지정 시 `--agent-config-path` 기준 `certs/<registration-id>.crt`,
    `certs/<registration-id>.key`를 기본 경로로 사용합니다.
  - 기본값:
    - `--agent-email`: `admin@example.com`
    - `--agent-server`: `https://localhost:9000/acme/acme/directory`
    - `--agent-domain`: `trusted.domain`
    - `--agent-responder-url`: `http://127.0.0.1:8080`
    - `--profile-hostname`: `localhost`
  - `bootroot service add`가 출력하는 `원격 실행 명령 템플릿`은 `--artifact`
    플래그를 사용합니다. `--agent-server`, `--agent-responder-url` 값은
    명령줄이 아닌 아티팩트에 포함됩니다. `--delivery-mode local-file`과
    `--delivery-mode remote-bootstrap` 모두에서 `bootroot service add`에
    `--agent-email`, `--agent-server`, `--agent-responder-url` 플래그를
    전달하면 non-default 토폴로지 값을 service-add 시점에 아티팩트에
    새길 수 있습니다. 플래그를 생략하면 localhost compose 기본값이 사용되며,
    이는 동일 호스트 배치에서만 맞습니다. 별도 서비스 머신에서는
    service-add 시점에 override를 전달하거나 아티팩트 전송 전에
    `bootstrap.json`을 편집하여 `stepca.internal`,
    `responder.internal` 같은 원격 접근 가능 엔드포인트로 교체해야 합니다.
  - `--delivery-mode remote-bootstrap`에서는 해석된 `--agent-email` /
    `--agent-server` / `--agent-responder-url` 값이 `state.json`의
    서비스 엔트리에 저장됩니다. 동일한 서비스 이름과 동일한 나머지
    플래그로 `bootroot service add`를 다시 실행하는 idempotent 재실행은
    저장된 값으로 `bootstrap.json`을 재생성하므로, 매번 플래그를
    다시 지정할 필요가 없습니다. 세 플래그 중 하나라도 다른 값으로
    재실행하면 생성된 아티팩트가 저장된 정의에서 조용히 벗어나는
    대신 중복으로 거부됩니다. 토폴로지를 변경하려면 서비스를
    삭제한 뒤 다시 추가하세요.
- `--ca-bundle-path`: 관리되는 step-ca trust bundle을 쓸 출력 경로.
  `--artifact` 미지정 시 필수.
- 갱신 후 훅 플래그: `--post-renew-command`,
  `--post-renew-arg`, `--post-renew-timeout-secs`,
  `--post-renew-on-failure`. 이 개별 필드 플래그는
  **단일 훅**이며 `--artifact`가 없을 때만 사용됩니다.
  `--artifact`가 제공되면 그 `post_renew_hooks` 배열이
  기준이 되며, 배열이 담고 있는 **모든** 훅이 순서대로
  원격 `agent.toml`에 렌더링됩니다 — 따라서 프리셋과
  커스텀 명령으로 등록된 서비스(`bootroot service add`
  참조)는 원격 호스트에서 두 훅을 모두 유지합니다. (이
  비대칭성은 `service add` CLI와 동일합니다: 아티팩트
  경로는 다중 훅, 개별 필드 플래그는 그렇지 않습니다.)
- `--summary-json`(선택), `--output text|json` (기본값 `text`)

`agent.toml`이 아직 없으면 bootstrap 단계에서 baseline을 생성한 뒤, 서비스용
관리 대상 프로필 블록을 갱신(없으면 추가)합니다.

원격 대상에 `agent.toml`이 이미 존재하지만 baseline 키(예: `email`,
`server`, `[acme].http_responder_url`)가 누락된 경우, bootstrap은
운영자가 커스터마이즈한 값을 덮어쓰지 않고 누락된 키만 채워 넣습니다.
아티팩트가 `--agent-email` / `--agent-server` / `--agent-responder-url`
오버라이드를 명시적으로 전달했다면(상위 `bootroot service add` 호출에서
전파된 값) 해당 값은 파일의 기존 값 위로 upsert되므로, KV 재렌더 루프가
운영자가 의도한 ACME 토폴로지를 bootroot-agent 내장 기본값으로 되돌리는
현상이 더 이상 발생하지 않습니다.

### `bootroot-remote apply-secret-id`

회전된 secret_id를 원격 서비스 머신에 반영합니다. 실행 중인
`bootroot-agent`의 fast-poll 루프가 이미 스스로 하는 일을 수동으로 가져오는
명령이며, 에이전트가 실행 중이 아닐 때 유용합니다. 호스트에 있는 현재
`secret_id`로 로그인하므로 그 `secret_id`가 아직 유효할 때만 동작하고,
`secret_id`가 만료된 호스트는 복구할 수 없습니다 —
[`secret_id`가 만료된 원격 호스트
복구](operations.md#recovering-a-remote-host-whose-secret_id-expired)를 참고하세요.

주요 입력:

- `--openbao-url`: OpenBao API URL (환경 변수: `OPENBAO_URL`)
- `--kv-mount`: OpenBao KV v2 마운트 경로 (환경 변수: `OPENBAO_KV_MOUNT`)
  (기본값 `secret`)
- `--registration-id`: 회전된 `secret_id`를 읽어올 KV 서브트리의 등록 키
  - `bootroot service add --registration-id`와 같은 경로 안전 규칙을
    따릅니다.
- `--role-id-path`, `--secret-id-path`
- `--ca-bundle-path`: `--openbao-url`이 `https://`일 때 TLS를 고정하는 PEM CA
  번들입니다. `bootroot-remote bootstrap`이 기록한 것과 동일한 CA 파일(에이전트의
  `[openbao].ca_bundle_path`)을 가리켜야 합니다. HTTPS에서는 필수이며, 없으면
  AppRole 로그인이 명확한 오류로 즉시 실패합니다. `http://`에서는 무시됩니다.
- `--output text|json` (기본값 `text`)

출력 보안 규칙:

- text 출력은 항목별 상세 오류 메시지를 redaction 처리
- JSON 출력은 머신 파싱용이며 민감 아티팩트로 취급

## bootroot-agent (갱신 데몬)

`bootroot-agent`는 `agent.toml`에 있는 서비스의 인증서를 발급·갱신하고,
post-renew 훅을 실행하며, fast-poll 루프로 자신의 `secret_id`, EAB, trust를
최신으로 유지합니다. 호스트 데몬으로 실행됩니다: Linux에서는 systemd 유닛,
macOS에서는 launchd 데몬입니다([운영](operations.md#launchd-operations-macos)
참고). `SIGHUP`은 설정을 다시 읽고, `SIGTERM`은 데몬을 멈춥니다.

주요 입력값:

- `--config <path>`(`-c`): 에이전트 설정 파일(기본값 `agent.toml`)
- `--eab-file <path>`: 프로비저닝된 `eab.json`. EAB 회전이 적용되려면
  필수입니다
- `--eab-kid`, `--eab-hmac`: 명령줄로 고정한 EAB. `--eab-file`과
  `agent.toml`보다 우선합니다
- `--email`, `--ca-url`, `--http-responder-url`, `--http-responder-hmac`:
  `agent.toml`의 해당 값을 덮어씁니다(마지막 두 개는
  `BOOTROOT_HTTP_RESPONDER_URL`, `BOOTROOT_HTTP_RESPONDER_HMAC`도 읽습니다)
- `--oneshot`: 데몬 루프 대신 한 번 발급하고 종료합니다
- `--log-file <path>`: 로그를 표준 출력/오류 대신 `<path>`에 씁니다(아래
  참고)

### 로그 출력 {#log-output}

`RUST_LOG`가 따로 지정하지 않으면 수준은 INFO입니다. `--log-file`이
없으면 로그는 표준 출력으로 갑니다: systemd 아래에서는 이벤트마다 그
이벤트의 우선순위를 가진 저널 항목 하나로, 그 밖에서는 타임스탬프가 붙은
일반 줄로 기록되며 터미널일 때만 색이 입혀집니다.

`--log-file <path>`를 주면 모든 로그 이벤트가 대신 `<path>`로 갑니다. 모든
플랫폼에서, systemd 아래에서도 마찬가지입니다:

- 각 이벤트는 타임스탬프가 붙고 색상 코드가 없는 일반 텍스트로, 옵션이
  없을 때와 같은 수준으로 기록됩니다.
- 파일은 덧붙이기(append)로 열리며 잘리지 않으므로, 재시작해도 이어서
  기록됩니다. 에이전트가 만드는 파일은 모드 `0640`을 받고, 이미 있는 파일은
  모드와 소유자를 그대로 유지합니다.
- 시작할 때 파일을 열 수 없으면(상위 디렉터리가 없거나 권한이 없는 경우)
  에이전트는 다른 일을 하기 전에 0이 아닌 상태로 종료하고, 그 이유를 표준
  오류에 출력합니다.
- 회전: 파일이 10 MiB(10,485,760바이트)보다 커지면, 에이전트는 다음
  이벤트를 쓰기 전에 파일을 회전합니다. `<path>.5`를 지우고, `<path>.4`를
  `<path>.5`로, 같은 식으로 `<path>.1`을 `<path>.2`까지 옮긴 뒤, `<path>`를
  `<path>.1`로 옮기고 새 `<path>`(모드 `0640`)를 엽니다. 없는 파일은
  건너뜁니다. 시작할 때 이미 10 MiB보다 큰 파일은 첫 이벤트 전에
  회전됩니다. 이벤트 하나가 두 파일에 나뉘어 기록되는 일은 없으며, 파일은
  많아야 여섯 개 — `<path>`와 `<path>.1`부터 `<path>.5`까지 — 이고
  `<path>.5`가 가장 오래된 것입니다.
- 회전 단계가 실패하면 에이전트는 열려 있는 파일에 계속 기록하고, 실패를
  표준 오류에 한 번 보고하며, 한도를 넘은 다음 이벤트에서 다시 시도합니다.
  종료하지는 않습니다. 재시도는 실패한 단계부터 이어서 하므로 이미 성공한
  단계를 되풀이하거나 파일을 더 지우지 않습니다: `<path>`를 `<path>.1`로
  옮긴 뒤 새 `<path>`를 열지 못했다면, 열 수 있을 때까지 이벤트는
  `<path>.1`에 계속 기록됩니다.
- 패닉 보고와, 명령줄 거부처럼 로깅이 설정되기 전에 출력되는 내용은 여전히
  표준 오류로 갑니다.

이 옵션은 launchd처럼 데몬의 표준 출력과 오류를 데몬이 살아 있는 내내 열어
두는 감독자를 위한 것입니다: 바깥에서 회전한 로그는 이름이 바뀐 파일에
계속 기록되기 때문입니다.
