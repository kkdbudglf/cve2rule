# CVE2Rule

신규 CVE의 공개 PoC를 격리된 Docker 환경에서 실행하고, 캡처한 패킷으로 Snort/Suricata 탐지 룰 초안을 작성하는 도구.

![분석가 콘솔](docs/images/console.png)

[읽기 전용 데모](https://kkdbudglf.github.io/cve2rule/demo/)

## 동작 방식

1. **수집** — NVD에서 CVSS 7.0 이상 신규 CVE 수집, EPSS·CISA KEV 정보 추가
2. **PoC 확인** — vulhub, Exploit-DB, nuclei 등에서 공개 PoC 검색
3. **검증 대상 선택** — 분석가가 콘솔에서 CVE와 PoC 선택
4. **환경 구축** — AI가 취약 버전·패치 버전·공격자 컨테이너 구성, 코드가 외부 통신 차단 여부 확인
5. **공격 재현** — 같은 PoC를 두 버전에 각각 실행하고 패킷 캡처
6. **룰 작성** — 취약 버전에서만 나온 요청·응답을 근거로 AI가 룰 작성, 코드가 룰 검사 후 Suricata로 탐지 테스트
7. **보고서** — 결과 표는 코드가, 설명은 AI가 작성

막히는 단계가 있으면 멈추고 분석가에게 넘긴다.

## 원칙

- AI가 만든 환경·룰·보고서는 코드로 다시 확인한다. 격리 여부, 탐지 테스트 결과, 보고서 수치는 AI가 바꿀 수 없다.
- 테스트 환경에서만 생기는 값(호스트명, 세션 ID, PoC User-Agent 등)은 룰에 넣지 않는다. `rules lint`가 검사한다. → [룰 품질](docs/rule-quality.md)
- 공격 성공까지 확인하지 못하면 그대로 기록한다(`reached_not_confirmed`). → [안전 원칙](docs/safety.md)

## 예시: CVE-2026-109618 PHP2Shell

PHP `session.upload_progress` 원격 코드 실행 취약점, CVSS 9.8, CISA KEV 등재 → [산출물](examples/CVE-2026-109618/)

| 항목 | 결과 |
|---|---|
| 테스트 환경 | `php:8.5.11-apache` 취약 버전, `php:8.5.12-apache` 패치 버전, 내부망 전용 |
| 버전 확인 | 패치에서 추가된 `_safe_femalloc` 함수가 취약 버전에는 없고 패치 버전에는 있음 |
| 공격 재현 | Exploit-DB 52704 PoC 실행, 취약 버전에서만 메모리 초과 오류와 손상된 쿠키 노출 |
| 탐지 테스트 | 룰 2개, Suricata 8.0.6 2/2 통과 |
| 판정 | 취약 지점 도달 확인, 원격 코드 실행은 미확인 |

```
alert http any any -> any any (msg:"C2R_attack_PHP_SessionUploadProgress_Multipart_Attempt";
  flow:established,to_server; http.method; content:"POST"; http.request_body;
  content:"name=|22|PHP_SESSION_UPLOAD_PROGRESS|22|"; fast_pattern; content:"name=|22|PHPSESSID|22|"; ...)
alert http any any -> any any (msg:"C2R_attack_PHP_OOMBailout_MemoryExhausted_Progress";
  flow:established,to_client; http.response_body; content:"Allowed memory size of "; fast_pattern;
  content:"bytes exhausted"; distance:0; within:64; ...)
```

탐지 테스트 다시 실행: `python -m cve2rule rules replay examples/CVE-2026-109618/rules/cases.json`

## 분석가 콘솔

`python -m cve2rule web` → http://127.0.0.1:8787

- 악용 위험순 정렬(KEV → EPSS → CVSS)
- CVE 한국어 AI 요약, 공격 유형 태그
- PoC 선택 후 검증 실행, 진행 로그 확인
- 룰·보고서·pcap 다운로드

→ [웹 콘솔](docs/web-console.md)

## 설치 및 실행

요구 사항: Python 3.11+(외부 패키지 없음), Docker, tshark, [Claude Code](https://docs.claude.com/en/docs/claude-code) CLI

```bash
./setup.sh                                  # venv, .env 템플릿, 환경 점검
python -m cve2rule collect --hours 24       # 신규 CVE 수집
python -m cve2rule poc                      # 공개 PoC 확인
python -m cve2rule web                      # 콘솔에서 검증 실행
python -m cve2rule advance CVE-XXXX-YYYY    # 또는 CLI로 한 건 실행
```

주기 실행은 cron으로 `python -m cve2rule run`을 등록한다. 명령과 설정 전체는 [구조](docs/OVERVIEW.md) 참고.

## 구조

```
cve2rule/          파이프라인 (표준 라이브러리만 사용)
  collect/  poc/   수집 · PoC 확인
  lab/             테스트 환경 구축 · 격리 확인
  detonate.py      PoC 실행 · 패킷 캡처
  rules/           패킷 비교 · 룰 검사 · Suricata 테스트
  report.py        보고서
  web.py  webui/   분석가 콘솔
.claude/skills/    AI 작업 지침
lab-templates/     취약 · 패치 · 공격자 컨테이너 템플릿
examples/          검증 완료 사례
docs/              문서
tests/             테스트
```

## 한계

- TLS 암호화 트래픽은 지원하지 않음
- 로컬 권한 상승처럼 네트워크에 보이지 않는 취약점은 대상 아님
- 상용 제품·펌웨어는 테스트 환경을 만들 수 없어 제외
- 자산 매칭과 센서 배포는 다루지 않음
