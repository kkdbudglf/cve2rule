# CVE2Rule — 구조 레퍼런스

짧은 소개는 [README](../README.md), 세부 주제는 [안전](safety.md) · [룰 품질](rule-quality.md) · [웹 콘솔](web-console.md).

## 1. 역할 분담

| 주체 | 맡는 일 |
|---|---|
| **코드** | 수집·PoC 검색, 격리 검증, 패킷 캡처, pcap 차분, 룰 lint, Suricata 재생 채점, 보고서 표, 유출 검사 |
| **AI** (헤드리스 `claude -p`) | 랩 구성, 룰 작성, 보고서 서술, CVE 한국어 요약 |
| **사람** | 검증할 CVE 선택, 격리·재현·룰이 막혔을 때의 판단 |

AI 가 무엇을 만들든 격리·캡처·lint·replay·보고서 숫자는 코드가 따로 계산한다. AI 가 틀리거나 과장해도 통과하지 못한다.

## 2. 상태 머신 — `work/state.sqlite3`

```
collected → poc_found → lab_ready → reproduced → rule_draft → validated → reported
```

| 상태 | 의미 | 만드는 단계 |
|---|---|---|
| `collected` | CVSS ≥ 7 신규 CVE 수집 | collect |
| `poc_found` | 공개 PoC 확보, 검토 대기 | poc |
| `lab_ready` | 격리 랩 구축 + 격리 검증 통과 | lab |
| `reproduced` | PoC 를 취약본·조치본에 실행, 캡처 완료 | detonate |
| `rule_draft` | 룰 초안 작성, 검증 전 또는 실패 | rules |
| `validated` | lint + Suricata 재생 통과 | rules |
| `reported` | 보고서 생성, 검증 완료 | report |

흐름 밖: `no_poc`(PoC 없음, 수집 때마다 다시 확인) · `needs_human`(어느 단계든 실패·예외·격리 깨짐).

- `cves` 테이블 — CVE 당 1행. 점수·KEV·EPSS·요약·공개일 + 단계별 산출 메타(`data` JSON: collect, poc, lab, run, validation, summary_ko)
- `events` 테이블 — 상태 전이마다 1행 추가만 하는 이력. 콘솔의 진행 이력이 이것을 읽는다
- 비밀값은 DB 에 넣지 않고 `.env` 에서만 읽는다

## 3. 단계

### ① 수집 `collect` — `cve2rule/collect/`
NVD CVE API 2.0 에서 기본 24시간 창의 변경분을 가져와 CVSS ≥ `min_cvss`(7.0)만 남기고 EPSS 로 보강한다.
`min_cvss` 에 맞춰 NVD 서버사이드 severity 필터를 걸고, 공개 30일 이내만 신규로 본다. GHSA·KEV 는 설정으로 켤 수 있다.

### ② PoC 확인 `poc` — `cve2rule/poc/`
출처 순서 = 재현성 순서: `vulhub` → `exploitdb` → `nuclei` → `poc_in_github` → `trickest` → `github_search`.
있으면 `poc_found`, 없으면 `no_poc`. 이 단계는 URL 만 모으고 아무것도 내려받지 않는다.

### ③ 랩 구축 `lab` — 🤖 — `cve2rule/lab/`, 스킬 `cve-lab-build`
AI 가 취약본(마지막 취약 버전) · 조치본(첫 조치 버전) · attacker 3컨테이너 랩을 만들고, 선택된 공개 PoC 를 원본 그대로 attacker 에 둔다.
두 빌드는 버전 문자열이 아니라 **수정 커밋이 추가한 심볼**(`fix_fingerprint`)로 증명한다.
코드(`lab/isolation.py`)가 격리를 다시 검사한다: 모든 네트워크 `internal: true`, 포트 공개·호스트 네트워크·privileged 없음,
attacker 에서 외부 접속 시도가 실제로 막히는지.

### ④ 재현·캡처 `detonate` — `cve2rule/detonate.py`, `capture.py`
격리를 다시 확인한 뒤 PoC flow 마다 취약본·조치본에 한 번씩 실행하고, 대상 컨테이너 네트워크 네임스페이스에 붙인
tcpdump 사이드카로 캡처한다 → `runs/<NN>/captures/{vuln,fixed}_<flow>.pcap`.
HTTP 응답 코드로 성공을 판정하지 않는다. 많은 취약점은 응답이 실행 여부와 무관하기 때문이다. 양쪽 캡처가 뜨면 다음 단계로 간다.

### ⑤ 룰 작성·검증 `rules` — 🤖 — `cve2rule/rules/`, 스킬 `cve-ids-rule`
- `diff.py` — 두 pcap 을 tshark 로 풀어 요청·응답별 후보를 뽑는다. 랩 흔적·가변 헤더는 걸러낸다
- AI 가 **Request 룰**(공격 요청 구조, 필수)과 **Response 룰**(조치본에는 없는 취약본 응답 문구가 있을 때만)을 쓴다
- `lint.py` — 메타데이터 검사, 랩 흔적(호스트명·세션 id·PoC UA·테스트 명령) 매칭 차단
- `replay.py` — Suricata 8.0.6 컨테이너(`--network none`)로 모든 pcap 재생, SID 별 경보 흐름 수가 기대값과 정확히 같아야 통과
- 실패하면 증거를 AI 에게 돌려 최대 3회 재시도, 그래도 안 되면 `needs_human`

### ⑥ 보고서 `report` — 🤖 — `cve2rule/report.py`, 스킬 `cve-report`
코드가 환경·캡처·룰·재생 결과 표를 먼저 채우고, AI 는 `<!-- narrative:* -->` 서술만 채운다. 숫자·해시·판정은 모델이 바꾸지 못한다.

## 4. CVE 하나의 산출물 — `work/<CVE>/`

```
case.json                      수집 스냅샷(CVSS·벡터·PoC 목록)
lab/compose.yaml, lab.json     3컨테이너 랩, fix_fingerprint, flows, incidentals
lab/attacker/poc*.py           공개 PoC 원본
lab/POC_PROVENANCE.md          PoC 출처·URL·sha256
runs/<NN>-differential/        captures/{vuln,fixed}_<flow>.pcap, result.json
detection/pcap-diff.json       요청·응답 차분 후보
rules/<cve>.rules, cases.json  룰, 검증 매트릭스
rules/validation/result.json   Suricata 재생 결과
logs/agent-*.log               AI 세션 기록
REPORT.md                      최종 보고서
```

`work/` 는 커밋하지 않는다. 저장소에 싣는 예시는 [`examples/`](../examples/) 에 있다.

## 5. CLI — `python -m cve2rule <command>`

| 명령 | 역할 |
|---|---|
| `collect [--hours N]` | 신규 CVE 수집 |
| `poc [CVE…]` | PoC 확인 |
| `lab <CVE>` | 🤖 랩 구축 |
| `lab-check <CVE>` | 격리 검증만 |
| `detonate <CVE>` | PoC 실행 + 캡처 |
| `rules draft <CVE>` | 🤖 룰 작성·검증 루프 |
| `rules diff <vuln.pcap> <fixed.pcap>` | pcap 차분 |
| `rules lint <file.rules>` | 룰 검사 |
| `rules replay <cases.json>` | Suricata 재생 매트릭스 |
| `rules check <CVE>` | 기존 룰 lint + replay, 통과 시 `validated` |
| `report <CVE>` | 🤖 보고서 |
| `advance <CVE>` | 현재 상태부터 막힐 때까지 전 단계 진행 |
| `run [--hours N]` | 스케줄 1회: 수집 → PoC 확인 → 대기열 advance |
| `web [--host --port]` | 분석가 콘솔 |
| `status [CVE] [--status …] [--json]` | 상태 조회 |
| `translate <CVE>` · `summarize` | CVE 한국어 요약 |
| `leak-check` | 유출 검사 |

모든 단계는 단독 실행되고 JSON 을 출력한다. `--force` 는 상태 가드를 무시한다.

## 6. 설정 — `config/pipeline.toml`

| 섹션 | 주요 키 |
|---|---|
| `[schedule]` | `interval_hours`, `lookback_hours`(24), `max_cases_per_tick` |
| `[collect]` | `min_cvss`(7.0), `max_age_days`(30), `score_policy`, `sources`, `enrich`, `cvss_versions` |
| `[poc]` | `sources`(순위), `cache_hours` |
| `[lab]` | `container_cli`, `agent_cmd`, `agent_allowed_tools`, `build_timeout_min` |
| `[capture]` | `sniffer_image`, `interface` |
| `[rules]` | `prefix`(C2R), `sid_base`, `suricata_image`, `max_iterations`, `incidental_tokens` |
| `[paths]` | `work`, `state_db` |

`.env`(gitignore): `NVD_API_KEY`, `GITHUB_TOKEN`, `ANTHROPIC_API_KEY`. 웹 설정 화면의 비밀이 아닌 값은 `config/settings.local.json`(gitignore)에 저장된다.

## 7. 모듈 지도

```
cve2rule/
├── collect/              ① NVD 2.0 + EPSS, 선택: GHSA·KEV
├── poc/                  ② PoC 출처 6종
├── lab/                  ③ AI 랩 구축 호출 + 격리 검증
├── capture.py            ④ tcpdump 사이드카
├── detonate.py           ④ PoC 실행 + 캡처
├── rules/                ⑤ diff · lint · replay · AI 룰 루프
├── report.py, templates/ ⑥ 보고서
├── state.py              SQLite 상태 머신 · 이력
├── pipeline.py           advance · tick
├── agent.py              헤드리스 claude -p 러너
├── translate.py, tags.py 한국어 요약 · 공격 유형 태그
├── leak.py               유출 검사
├── web.py, webui/        분석가 콘솔
└── cli.py                명령 라우팅
```
