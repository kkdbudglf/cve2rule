# 분석가 콘솔 (웹)

`python -m cve2rule web` → http://127.0.0.1:8787

## 역할 분담

| 계층 | 하는 일 |
|---|---|
| **스케줄러 (무인)** | `collect` → `poc` 까지만 실행. PoC 가 있는 CVE 는 `poc_found`(검토 대기)에서 멈춘다 |
| **콘솔 (분석가)** | 검토 대기 목록 확인 → 재현에 쓸 PoC 선택 → **검증** → 결과(룰·보고서·pcap) 확인 |
| **CLI + AI (엔진)** | `advance`: 랩 구축 → 재현·캡처 → 룰 작성·검증 → 보고서 |

비싼 랩 구축은 분석가가 **검증**을 누른 CVE 만 돈다. PoC 실제 다운로드도 랩 단계에서 일어나므로
"검토 전에는 익스플로잇을 받지 않는다"가 단계 경계로 성립한다.

## 화면

- **목록** — 심각도 필터(Critical/High), 검색, 상태 칩(미검증·검증 중·검증 완료·ISSUE), CWE 기반 공격 유형 태그
- **상세** — CVSS·EPSS·공개일·공격 벡터, 한국어 AI 요약, 영향받는 버전, PoC 참조(1순위 표시), 진행 단계 스테퍼,
  진행 이력, 산출물(룰·REPORT.md·pcap) 다운로드
- **최신화 / 자동 수집** — 최근 24시간 신규 CVE 수집 + PoC 확인을 수동 또는 주기 실행
- **설정** — NVD·GitHub·Anthropic 키를 `.env` 에 저장, Docker·tshark·claude 환경 상태판, NVD CVSS 버전 선택

## 상태 매핑

```
collected → poc_found → [검증] → lab_ready → reproduced → rule_draft → validated → reported
                 │                       (어느 단계든 실패) → needs_human → [재시도]
             검토 대기                                                          검증 완료
```

## 구현

- `cve2rule/web.py` — 표준 라이브러리 `ThreadingHTTPServer`, 외부 의존성 없음
- 요청마다 `State` 를 새로 열어, 백그라운드 `advance` 프로세스가 커밋한 최신 상태를 읽는다
- **검증·재시도** = `python -m cve2rule advance <CVE>` 를 별도 프로세스 그룹으로 실행, 로그는 `work/<CVE>-advance.out`
- **중지** = 프로세스 그룹 종료, **제거** = 컨테이너·이미지·네트워크·`work/<CVE>`·DB 기록 삭제
- `cve2rule/webui/index.html` — 바닐라 JS 단일 페이지, 빌드 없음

### HTTP 엔드포인트

| 메서드·경로 | 동작 |
|---|---|
| `GET /api/board` | 상태별 CVE 목록 |
| `GET /api/cve/{cve}` | 상세 |
| `GET /api/cve/{cve}/rules` · `/report` · `/file?path=` | 룰 · 보고서 · 산출물 파일(`work/<CVE>/` 하위로 제한) |
| `GET /api/cve/{cve}/stream` | 진행 로그 |
| `POST /api/refresh` · `/api/collect` · `/api/autocollect` | 최신화 · 수집 · 자동 수집 설정 |
| `GET/POST /api/settings` | 키·환경 설정 |
| `POST /api/cve/{cve}/validate` | `poc_found` 에서만 → `advance` 시작 |
| `POST /api/cve/{cve}/retry` · `/stop` · `/purge` · `/translate` | 재시도 · 중지 · 제거 · 한국어 요약 |

## 안전

- 기본 **127.0.0.1 바인드**. 외부에 노출하려면 인증과 격리를 따로 갖춰야 한다.
- CVE id 와 파일 경로는 정규식과 `resolve()` 로 검증해 디렉터리 탈출을 막는다.
- 검증은 `poc_found` 상태에서만 허용한다(그 외 409).
