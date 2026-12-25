# 룰 실행기

Sigma 룰 하나와 로그 묶음 하나를 받아 어느 이벤트가 걸렸는지 돌려준다. 이후의 모든 판정이 이 결과에 기대므로, 이 문서는 실행기가 어떻게 동작하고 그 결과를 무엇에 대조해 확인했는지를 적는다.

## 구조

```
로그 파일 (EVTX, XML)
   │  읽기: 필드 이름과 값을 한 형식으로 맞춘다. 읽지 못한 레코드는 센다.
   ▼
이벤트 저장소 (SQLite 파일, 로그 묶음마다 하나, 읽기 전용)
   ▲
   │  실행: 룰을 SQL로 바꿔 돌린다.
Sigma 룰 ── 검사 ── 로그 소스 해석 ── SQL 변환(pySigma)
   │
   ▼
실행 결과 ── 기록 ──▶ PostgreSQL (룰 판본, 로그 묶음, 실행, 걸린 이벤트)
```

### 결과는 다섯 가지다

| 결과 | 뜻 |
|---|---|
| `ok` | 룰이 실행됐다. 걸린 이벤트가 0건일 수도 있다 |
| `invalid_rule` | Sigma 문법에 맞지 않는다 |
| `unsupported` | 올바른 룰이지만 이 실행기가 돌리지 못한다 |
| `unverifiable` | 이 로그 묶음으로는 평가할 수 없다 |
| `error` | 실행 중 실패했다(시간 초과 포함) |

"걸린 것 없음"은 `ok`이면서 0건일 때만 나온다. 돌리지 못한 룰이 "0건"으로 보고되면 "오탐 없는 좋은 룰"로 읽히기 때문에 둘을 섞지 않는다.

`unverifiable`은 두 경우다. 로그 묶음에 룰이 보는 종류의 이벤트가 하나도 없을 때, 그리고 룰이 검사하는 필드가 그 이벤트들에 하나도 없을 때다. 필드 일부만 없으면 `ok`로 실행하고 없는 필드를 `missing_fields`에 적는다.

### 설계에서 고른 것

**실행은 SQLite에서 한다.** 룰을 pySigma로 SQL로 바꿔 돌린다. 수정 에이전트는 수정안마다 공격 로그와 정상 로그 여러 묶음을 다시 돌려야 해서 속도가 필요하다. 측정값은 아래 "속도"에 있다.

**이벤트는 JSON 한 칸에 담는다.** 필드마다 열을 만드는 방식은 Windows 로그 전체에서 열이 수천 개가 된다. 여기서는 룰이 쓰는 필드만 실행할 때 꺼낸다. 로그에 없는 필드는 자연스럽게 "값 없음"이 된다.

**로그 소스는 SigmaHQ의 대응표를 따른다.** `category: process_creation`인 룰은 Sysmon 1번 이벤트와 Security 4688번 이벤트 양쪽에서 평가한다. Security 쪽은 필드 이름이 다르므로(`Image` → `NewProcessName`) 바꿔서 돌린다. 대응표는 SigmaHQ가 CI에서 쓰는 `tests/thor.yml`에서 생성한다(`scripts/build_logsource_map.py`).

**룰은 읽기만 할 수 있다.** 세 겹으로 막는다. 저장소 파일을 읽기 전용으로 연다. 룰에서 만든 SQL은 조회와 함수 호출만 허용한다. 실행 시간에 상한을 둔다. 룰은 LLM이 쓰거나 사용자가 올리는 입력이므로 신뢰하지 않는다.

**정규식은 RE2로 돌린다.** `^(a+)+$` 같은 정규식은 역추적 방식 엔진에서 입력 길이에 따라 끝나지 않는다. RE2는 입력 길이에 비례하는 시간 안에 끝난다. RE2가 받지 않는 문법(전후방 탐색 등)을 쓴 룰은 `invalid_rule`이다.

**결과 기록은 중복되지 않는다.** (룰 판본, 로그 묶음, 실행기 버전)이 같으면 한 번만 기록한다. 판본과 묶음은 내용의 해시로 구분한다. 같은 입력에서 이전과 다른 결과가 나오면 조용히 덮어쓰지 않고 오류를 낸다.

## 공식 도구와의 대조

SigmaHQ는 CI에서 `evtx-sigma-checker`로 룰을 검사한다. 같은 룰, 같은 로그를 두 실행기에 넣고 결과를 비교했다. 재현 명령은 맨 아래에 있고, 전체 결과는 [`reports/crosscheck.json`](../reports/crosscheck.json)이다.

<!-- crosscheck:begin -->
Sigma 룰은 커밋 `7e5653f`, 실행기 버전은 1이다.

**공격 샘플** (룰마다 딸린, 그 룰이 잡아야 하는 로그)

| 항목 | 값 |
|---|---|
| 샘플 | 474 |
| 우리 실행기에서 해당 룰이 걸린 샘플 | 474 |
| 공식 도구에서 해당 룰이 걸린 샘플 | 474 |
| 걸린 건수가 공식 도구와 같은 샘플 | 473 |
| 기대 건수가 적혀 있는 샘플 | 444 |
| 그중 우리 결과가 기대 건수와 같은 샘플 | 444 |
| 그중 공식 도구 결과가 기대 건수와 같은 샘플 | 443 |

**정상 로그** (모든 룰을 돌려, 룰마다 걸린 이벤트의 집합이 같은지 비교)

| 로그 묶음 | 이벤트 | 읽지 못한 레코드 | 비교한 룰 | 걸린 이벤트가 같은 룰 | 다른 룰 | 공식 도구에서 걸린 룰 | 우리가 돌리지 못한 룰 (그중 공식 도구에서 걸린 룰) |
|---|---|---|---|---|---|---|---|
| win7-x86 | 130,028 | 0 | 2,845 | 2,843 | 2 | 22 | 184 (0) |
| Logs_Client | 784,156 | 0 | 2,845 | 2,845 | 0 | 40 | 184 (0) |
| Win2022-AD | 451,934 | 0 | 2,845 | 2,840 | 5 | 26 | 184 (0) |

비교한 룰에는 공식 도구가 평가하지 않는 `informational` 등급 룰 13개와 우리가 돌리지 못한 룰이 들어 있지 않다.

**룰 3,042개의 실행 결과** (win7-x86 기준)

| 결과 | 룰 수 |
|---|---|
| 실행됨 (`ok`) | 2,341 |
| 이 로그로는 평가 불가 (`unverifiable`) | 517 |
| 실행 못 함 (`unsupported`) | 184 |
| 문법 오류 (`invalid_rule`) | 0 |
| 실행 중 실패 (`error`) | 0 |

실행하지 못한 이유:

- log source category=… product=None has no Windows event mapping: 106
- log source category=… product=… has no Windows event mapping: 55
- product=… is not a Windows log source: 16
- service=… has no known Windows channel: 5
- SigmaPlaceholderError: Attempt to convert unhandled placeholder … into query.: 2

정상 로그에서 결과가 다른 룰:

- `rules-threat-hunting/windows/powershell/powershell_classic/posh_pc_alternate_powershell_hosts.yml`
- `rules/windows/builtin/security/win_security_disable_event_auditing.yml`
- `rules/windows/builtin/security/win_security_disable_event_auditing_critical.yml`
- `rules/windows/powershell/powershell_classic/posh_pc_remote_powershell_session.yml`
- `rules/windows/powershell/powershell_classic/posh_pc_wsman_com_provider_no_powershell.yml`
<!-- crosscheck:end -->

### 어긋난 곳과 그 이유

어긋난 곳은 세 종류이고, 전부 원인을 확인했다.

**1. 같은 이벤트를 두 번 세는 경우 (공격 샘플 1건).** 키워드로 찾는 룰(`win_alert_mimikatz_keywords`)에서 공식 도구는 2건, 우리는 1건을 보고한다. 샘플에 적힌 기대 건수는 1이다. 기대 건수가 적힌 샘플에서는 우리 결과가 전부 기대 건수와 같다.

**2. GUID의 표기 (룰 2개, 정상 로그 두 묶음).** EVTX는 GUID를 이진값으로 저장하고, 문자열로 바꾸는 방식은 읽는 도구가 정한다. 공식 도구는 중괄호 없이 대문자로, 우리가 쓰는 파서는 중괄호를 붙여 소문자로 낸다. `win_security_disable_event_auditing_critical` 룰은 `'{0CCE9210-…}'`처럼 중괄호를 붙여 값을 적어 두었다. 그래서 공식 도구에서는 이 룰이 걸리지 않고, 이 룰과 겹치지 않게 같은 GUID를 빼 두었던 짝 룰(`win_security_disable_event_auditing`) 쪽에서 대신 걸린다. 우리 쪽에서는 룰에 적힌 대로 걸린다. 두 룰에 걸린 이벤트를 합치면 양쪽이 같다(Windows 7 묶음 12건, AD 묶음 17건).

룰 작성자가 중괄호를 붙여 적었으므로 우리 쪽 동작을 유지했다. Windows가 이벤트 XML에서 GUID를 실제로 어떻게 표기하는지는 이 환경에서 직접 확인하지 못했다.

**3. 옛 PowerShell 로그 (룰 3개, AD 묶음).** `Windows PowerShell` 채널의 이벤트는 값에 이름이 없다. Sigma 룰은 이 값들을 `Data`라는 필드로 본다(`Data|contains: 'HostName=ServerRemoteHost'`). 우리는 이름 없는 값들을 이어 붙여 `Data`로 두었고, 그 결과 AD 묶음의 원격 PowerShell 세션 이벤트에서 룰 3개가 걸린다. 해당 이벤트에는 룰이 찾는 문자열이 실제로 들어 있다.

공식 도구는 이 채널에서 한 건도 보고하지 않는다. 정상 로그 일곱 묶음과 공격 샘플 474개 전체에서 그렇다. 이 채널을 보는 룰 15개에는 공격 샘플도 없다. 그래서 이 15개 룰에 대해서는 공식 도구가 비교 기준이 되지 못하고, 우리 결과는 룰의 글자 그대로의 뜻과 이벤트 내용으로만 확인했다.

**비교에서 뺀 룰.** 공식 도구는 `informational` 등급 룰을 평가하지 않는다. 우리가 돌리지 못한 룰도 "일치"로 세지 않고 뺐다. 둘 다 위 표에 수를 적었다.

### 이 대조가 말해 주지 않는 것

- 정상 로그에서 일치한 룰의 대부분은 양쪽 모두 0건이다. 실제로 걸린 룰의 수는 위 표의 "공식 도구에서 걸린 룰"에 적었다.
- 두 실행기가 같은 방식으로 틀리는 경우는 이 대조로 잡히지 않는다.
- EVTX가 아닌 XML 로그는 공식 도구가 읽지 못해 대조하지 못했다. XML 읽기는 손으로 만든 이벤트로 테스트했고, 실제 XML 로그 하나(7,960건)를 읽지 못한 레코드 없이 읽는 것만 확인했다.
- 정상 로그 일곱 묶음 가운데 세 묶음만 대조했다.

## 속도

| 측정 | 값 |
|---|---|
| EVTX 읽기 | 13만 건에 7초 |
| 룰 하나, 13만 건 묶음 | 보통 0.02~0.05초 |
| 룰 3,042개, 78만 건 묶음 | 약 7분 (룰당 평균 0.14초) |
| 가장 느린 종류 | 모든 채널에서 키워드를 찾는 룰. 78만 건에 9초 |

키워드 룰은 처음에 78만 건 묶음에서 60초 상한을 넘겼다. 이벤트의 전체 텍스트를 키워드마다 다시 만들고 있었기 때문이고, 한 번만 만들도록 고쳤다.

## 돌리지 못하는 룰

대조에 쓴 룰 폴더 세 곳(`rules/windows`, `rules-emerging-threats`, `rules-threat-hunting`)에서 돌리지 못하는 룰의 수와 이유는 위의 "실행하지 못한 이유"에 있다. 대부분 Windows 이벤트 로그가 아닌 로그 소스를 쓰는 룰이다. 여러 이벤트를 묶어 보는 상관 룰과 옛 집계 문법(`| count()`)도 지원하지 않는다.

## 0단계 측정과의 차이

0단계에서는 다른 실행기(Zircolite)로 손으로 쓴 룰 두 개를 돌렸다. 같은 룰을 이 실행기로 다시 돌린 결과다.

| 룰 | 공격 로그 | Windows 7 정상 로그 | 0단계 값 |
|---|---|---|---|
| 좁게 쓴 룰 | 1 | 0 | 1 / 0 |
| 일부러 넓게 쓴 룰 | 59 | 27 | 59 / 14 |

넓은 룰의 정상 로그 건수가 14에서 27로 늘었다. 0단계의 실행기는 Sysmon 이벤트만 봤고, 이 실행기는 Security 4688 이벤트도 본다. 27건은 Sysmon 14건과 Security 13건이다.

## 재현

```bash
uv run python -m ruleproof.data.fetch sigma evtx-sigma-checker baseline-win7-x86
```

```bash
mkdir -p data/cache/extracted && tar -xzf data/cache/baseline-win7-x86/win7-x86.tgz -C data/cache/extracted
```

```bash
uv run python scripts/crosscheck.py --sigma data/cache/sigma --checker data/cache/evtx-sigma-checker/evtx-sigma-checker --baseline data/cache/extracted/win7-x86 --out /tmp/crosscheck.json --check-against reports/crosscheck.json
```

마지막 명령은 결과가 커밋된 보고서와 다르면 실패한다. CI에서도 같은 명령을 돌린다.
