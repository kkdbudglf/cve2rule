# 안전 원칙

## PoC는 수정하지 않고 격리 환경에서 실행

실제 공격 트래픽과 같은 패킷을 얻기 위해 공개 PoC를 수정 없이 실행한다. 대신 외부 통신이 막힌 격리 환경에서만 실행한다.

- 수집 단계는 PoC의 URL만 모은다. 호스트에 내려받거나 실행하지 않는다.
- 랩 에이전트는 PoC 내용을 먼저 확인한 뒤 `attacker` 컨테이너 안에서만 실행한다. PoC 출처와 sha256은 `POC_PROVENANCE.md`에 남긴다.
- PoC에 없는 공격 코드는 추가하지 않는다. 공개 PoC가 취약 지점 도달까지만이면 `impact=reached_not_confirmed`로 기록한다.

## 격리 확인

`cve2rule lab-check`가 PoC 실행 직전마다 확인하고, 하나라도 실패하면 실행하지 않고 `needs_human`으로 멈춘다.

| 검사 | 방법 |
|---|---|
| 내부망 | `docker compose config --format json`의 모든 network가 `internal: true` |
| 포트 미공개 | 서비스에 `ports:` 없음, 실행 중 컨테이너의 `HostConfig.PortBindings` 비어 있음 |
| 호스트 네트워크 금지 | `network_mode`, `host` 네트워크, `privileged` 없음 |
| 외부 통신 차단 | attacker 컨테이너에서 `1.1.1.1:443` 연결을 시도해 실패해야 통과 |

패킷 캡처는 대상 컨테이너의 network namespace에 붙인 tcpdump 컨테이너로 한다. 호스트 네트워크는 캡처하지 않는다.

## 사람이 판단하는 지점

1. **격리 실패** — 자동으로 진행하지 않고 `needs_human`으로 넘긴다.
2. **라이선스 필요 제품** — 에이전트가 멈추고 사람에게 넘긴다.
3. **재현 실패** — 실패 사유와 함께 사람에게 넘긴다.
4. **검증 시작** — 랩 구축은 분석가가 콘솔에서 `검증`을 누른 CVE만 진행한다. 주기 실행은 PoC 확인까지만 한다.

## 공개 전 점검

- `cve2rule leak-check`는 호스트 경로, 이메일, 토큰·키, `config/leak-patterns.local.txt`(gitignore)의 개인 패턴을 검사한다.
  CI에서도 실행되지만 개인 패턴 파일은 커밋되지 않으므로 push 전에 로컬에서 한 번 실행한다.
- `work/`(상태 DB, 랩, 캡처)와 `.env`는 커밋하지 않는다. 예시 산출물은 `examples/`에 두고 pcap은 gzip으로 압축한다.
