# CVE2Rule

신규 CVE 를 격리 랩에서 공개 PoC 로 재현하고, 그 패킷에서 Snort/Suricata 탐지 룰 초안을 자동으로 만드는 파이프라인.

신규 CVE 가 공개되면 공격자는 그날 공개된 PoC 그대로 인터넷을 스캔한다. 방어 측이 룰을 손으로 만들려면 취약 환경을 세우고,
PoC 를 돌리고, 패킷에서 공격의 본질과 랩 흔적을 가려내야 한다. CVE 하나에 반나절이 걸리는 이 반복 작업을 파이프라인으로 묶었다.
목표는 AI 가 룰을 대신 쓰는 것이 아니라, **분석가가 바로 검토할 수 있는 근거를 갖춘 룰 초안**이다.

## 파이프라인

```mermaid
flowchart LR
    A["수집<br/>NVD · EPSS · KEV<br/>CVSS ≥ 7"] --> B{"공개 PoC?<br/>vulhub · Exploit-DB<br/>nuclei 외"}
    B -- 없음 --> M[("모니터링 유지")]
    B -- 있음 --> Q["👤 분석가<br/>검증할 CVE·PoC 선택"]
    Q --> L["🤖 랩 구축<br/>취약본 · 조치본 · attacker"]
    L --> I{"격리 검증<br/>internal · 포트 · egress"}
    I -- 실패 --> H["👤 needs_human"]
    I -- 통과 --> D["PoC 원본 실행<br/>양쪽 패킷 캡처"]
    D --> R["🤖 룰 초안<br/>pcap 차분 → 불변식"]
    R --> V{"lint +<br/>Suricata 재생"}
    V -- 실패 --> R
    V -- 통과 --> P["🤖 보고서<br/>표는 코드 · 서술은 AI"]
```

## 설계

| | |
|---|---|
| **AI 는 쓰되 믿지 않는다** | 랩 구성·룰 작성·보고서 서술은 AI. 격리 검증, 캡처, lint, Suricata 재생 채점, 보고서 수치는 코드가 따로 계산한다 |
| **취약본 ↔ 조치본 차분** | 같은 PoC 를 마지막 취약 버전과 첫 조치 버전에 보내고, 취약본에서만 나오는 응답을 룰 근거로 쓴다. 두 빌드는 버전 문자열이 아니라 수정 커밋이 추가한 심볼로 증명한다 |
| **불변식만 매칭** | 랩 호스트명·세션 id·PoC User-Agent 를 매칭하면 랩에서는 100%, 실전에서는 0% 다. `rules lint` 가 이런 흔적을 기계적으로 막는다 → [룰 품질](docs/rule-quality.md) |
| **정직한 판정** | 메모리 손상류는 싱크 도달까지만 재현하고 `reached_not_confirmed` 로 남긴다. 경보가 증명하는 범위와 못 하는 범위를 보고서에 나눠 쓴다 |
| **사람 게이트** | 비싼 랩 구축은 분석가가 고른 CVE 만 돈다. 격리·재현·룰이 막히면 자동으로 멈추고 넘긴다 → [안전 원칙](docs/safety.md) |

## 결과 예시

**[CVE-2026-109618 PHP2Shell](examples/CVE-2026-109618/)** — PHP `session.upload_progress` OOM 상태 손상 RCE, CVSS 9.8, CISA KEV 등재

| 단계 | 결과 |
|---|---|
| 랩 | 공식 이미지 `php:8.5.11-apache` 취약본 ↔ `php:8.5.12-apache` 조치본, digest 고정, internal 네트워크 |
| 빌드 증명 | 수정이 추가한 `_safe_femalloc` / `_safe_ferealloc` 심볼: 취약본 부재, 조치본 존재 |
| 재현 | Exploit-DB 52704 PoC 원본 실행. 취약본만 OOM 치명 오류와 손상 쿠키 유출, 조치본은 과대 POST 선거부 |
| 룰 | Request 룰 1개 + Response 룰 1개, Suricata 8.0.6 재생 **2/2 통과** |
| 판정 | `reached_not_confirmed` — OOM 도달·정보 노출까지 재현, 종단간 RCE 는 확인하지 않음 |

```
alert http any any -> any any (msg:"C2R_attack_PHP_SessionUploadProgress_Multipart_Attempt";
  flow:established,to_server; http.method; content:"POST"; http.request_body;
  content:"name=|22|PHP_SESSION_UPLOAD_PROGRESS|22|"; fast_pattern; content:"name=|22|PHPSESSID|22|"; ...)
alert http any any -> any any (msg:"C2R_attack_PHP_OOMBailout_MemoryExhausted_Progress";
  flow:established,to_client; http.response_body; content:"Allowed memory size of "; fast_pattern;
  content:"bytes exhausted"; distance:0; within:64; ...)
```

예시 폴더에서 바로 다시 검증할 수 있다:
`python -m cve2rule rules replay examples/CVE-2026-109618/rules/cases.json`

## 분석가 콘솔

`python -m cve2rule web` → http://127.0.0.1:8787 · **[읽기 전용 데모](https://kkdbudglf.github.io/cve2rule/demo/)**

- 악용 위험순 정렬(KEV → EPSS → CVSS), 오늘 수집·PoC 확보·검증 완료·생성 룰 수 요약
- 수집 직후 한국어 AI 요약, CWE 기반 공격 유형 태그, vulhub 랩 제공 표시
- PoC 선택 후 검증 시작, 단계 진행 표시, 실시간 로그, 룰·보고서·pcap 묶음 다운로드, `/#CVE-YYYY-NNNN` 딥링크
- 자동 수집 주기 설정, CVE 번호 단건 수집, 키·환경 상태 설정

→ [웹 콘솔 설계](docs/web-console.md)

## 빠른 시작

요구 사항: Python 3.11+(외부 패키지 없음), Docker, tshark, [Claude Code](https://docs.claude.com/en/docs/claude-code) CLI

```bash
./setup.sh                                  # venv, 패키지, .env 템플릿, 환경 점검
python -m cve2rule collect --hours 24       # 신규 CVE 수집
python -m cve2rule poc                      # 공개 PoC 확인
python -m cve2rule web                      # 콘솔에서 검토 → 검증
python -m cve2rule advance CVE-XXXX-YYYY    # 또는 CLI 로 한 건 끝까지
```

스케줄 운영은 cron 으로 `python -m cve2rule run` 을 주기 실행한다. 단계별 명령과 설정은 [구조 레퍼런스](docs/OVERVIEW.md) 참고.

## 구조

```
cve2rule/          파이프라인 (표준 라이브러리만)
  collect/  poc/   수집 · PoC 확인
  lab/             AI 랩 구축 + 격리 검증
  detonate.py      PoC 실행 + 캡처
  rules/           pcap 차분 · lint · Suricata 재생 · AI 룰 루프
  report.py        보고서
  web.py  webui/   분석가 콘솔
.claude/skills/    AI 단계 계약: cve-lab-build · cve-ids-rule · cve-report
lab-templates/     취약본 · 조치본 · attacker 3컨테이너 템플릿
examples/          검증 완료 케이스 산출물
docs/              구조 · 안전 · 룰 품질 · 콘솔
tests/             단위 테스트
```

## 한계와 다음 단계

- TLS 트래픽은 평문 확보 후 같은 차분이 필요하다(keylog, mitmproxy)
- 로컬 권한 상승처럼 네트워크에 안 보이는 취약점은 호스트 기반 Sigma 룰로 분기해야 한다
- 상용 제품·펌웨어는 랩을 만들 수 없어 대상에서 빠진다
- 자산 매칭(CPE ↔ 내부 CMDB)과 센서 배포는 운영 환경 단계라 이 저장소에서 다루지 않는다
