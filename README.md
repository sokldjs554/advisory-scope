# ruleproof

놓친 공격 로그를 받아 탐지룰(Sigma)을 고치고, 예전 공격과 정상 로그에 다시 돌려 검증하는 도구.

> **현재 상태: 0단계.** 프로젝트 뼈대와 외부 자료 검증까지만 있다. 룰 실행기, 룰 수정 에이전트, 화면은 아직 없다. 계획은 [`docs/roadmap.md`](docs/roadmap.md)에 있다.

## 지금 되는 것

- 평가에 쓸 외부 자료의 목록과 검증: 주소, 고정된 버전, sha256, 라이선스를 [`data/sources.yml`](data/sources.yml)에 두고, 받은 파일의 해시가 다르면 쓰지 않는다.
- PostgreSQL과 앱 컨테이너, 조회 전용 DB 역할.
- 상태 확인 API(`/healthz`): DB에 실제로 질의한 결과만 보고한다.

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

외부 자료 받기:

```bash
uv run python -m ruleproof.data.fetch --list
```

```bash
uv run python -m ruleproof.data.fetch evtx-sigma-checker baseline-win7-x86
```

## 하지 않는 것

공격을 실행하지 않는다. 실제 시스템을 스캔하지 않는다. 만든 룰을 운영 장비에 자동으로 배포하지 않는다. 입력은 공개된 녹화 로그와 사용자가 올린 로그뿐이다.

## 외부 자료와 라이선스

자료는 저장소에 포함하지 않고 받아서 쓴다. 출처와 라이선스는 [`docs/data-sources.md`](docs/data-sources.md)에 있다.
