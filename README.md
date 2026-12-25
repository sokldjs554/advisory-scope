# ruleproof

놓친 공격 로그를 받아 탐지룰(Sigma)을 고치고, 예전 공격과 정상 로그에 다시 돌려 검증하는 도구.

> **현재 상태: 1단계.** 룰 실행기까지 있다. 룰을 고치는 에이전트와 화면은 아직 없다. 계획은 [`docs/roadmap.md`](docs/roadmap.md)에 있다.

## 지금 되는 것

- **룰 실행기.** Sigma 룰과 로그(EVTX, Windows 이벤트 XML)를 넣으면 어느 이벤트가 걸렸는지 돌려준다. 실행하지 못한 룰이나 그 로그로 평가할 수 없는 룰은 "걸린 것 없음"과 구분해 보고한다. 설계와 검증은 [`docs/runner.md`](docs/runner.md).
- **공식 도구와의 대조.** SigmaHQ가 CI에서 쓰는 검사 도구와 같은 룰, 같은 로그로 결과를 비교했다. 결과는 [`reports/crosscheck.json`](reports/crosscheck.json)에 있고, CI가 매번 다시 돌려 같은지 확인한다.
- **결과 기록.** 룰 판본, 로그 묶음, 실행 결과를 PostgreSQL에 중복 없이 남긴다.
- **외부 자료 검증.** 주소, 고정된 버전, sha256, 라이선스를 [`data/sources.yml`](data/sources.yml)에 두고, 받은 파일의 해시가 다르면 쓰지 않는다.

## 실행

```bash
make install   # 의존성 설치 (uv 필요)
```

```bash
make test      # DB 없이 도는 테스트
```

```bash
make up        # PostgreSQL과 앱을 컨테이너로 띄운다
```

```bash
make test-all  # DB가 필요한 테스트까지
```

### 룰을 로그에 돌려 보기

공개된 공격 녹화 로그 하나를 받아 이벤트 저장소로 만든다.

```bash
uv run python -m ruleproof.data.fetch sigma attack-t1003.001-atomic
```

```bash
uv run python -m ruleproof.cli ingest data/cache/attack-t1003.001-atomic --name t1003 --out data/cache/t1003.sqlite
```

SigmaHQ의 룰 하나를 그 로그에 돌린다.

```bash
uv run python -m ruleproof.cli run data/cache/sigma/rules/windows/process_access/proc_access_win_lsass_memdump.yml data/cache/t1003.sqlite
```

### 공식 도구와의 대조를 다시 돌리기

```bash
make crosscheck
```

## 하지 않는 것

공격을 실행하지 않는다. 실제 시스템을 스캔하지 않는다. 만든 룰을 운영 장비에 자동으로 배포하지 않는다. 입력은 공개된 녹화 로그와 사용자가 올린 로그뿐이다.

## 외부 자료와 라이선스

자료는 저장소에 포함하지 않고 받아서 쓴다. 출처와 라이선스는 [`docs/data-sources.md`](docs/data-sources.md)에 있다.
