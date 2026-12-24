# $cve — $title

> CVE2Rule 자동 생성 초안. 분석가 검토 전에는 운영 센서에 배포하지 않는다.

## 요약

| 항목 | 값 |
|---|---|
| CVSS | $cvss |
| CISA KEV | $kev |
| EPSS | $epss |
| 공개 PoC | $poc_summary |
| 재현 판정 | $verdict |
| 영향 확인 수준 | `$impact` |
| 탐지 룰 | $rule_count개 · replay $replay_summary |

<!-- narrative:overview -->

## ① 환경 구성

| 역할 | 컨테이너 | 이미지 |
|---|---|---|
$lab_table

<!-- narrative:environment -->

## ② 재현 — 취약본 ↔ 조치본 차분 (`runs/$run`)

| 흐름 | 종료코드 | 캡처 sha256 |
|---|:-:|---|
$flow_table

판정 근거: $verdict_reasons

<!-- narrative:reproduction -->

## ③ 탐지 룰

| SID | 탐지명 | 방향 |
|---|---|---|
$rule_table

### 검증 매트릭스

| 케이스 | 기대 (SID: 흐름 수) | 실제 | 결과 |
|---|---|---|:-:|
$replay_table

<!-- narrative:detection -->

## ④ 관제 분석 가이드

<!-- narrative:triage -->

## ⑤ MITRE ATT&CK

<!-- narrative:attack -->

## ⑥ 한계와 인접 경로

<!-- narrative:limitations -->
