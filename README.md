# oss4oss — OpenSource for OpenSource (파트 1)

레포 URL 또는 로컬 경로를 넣으면:

**SBOM(Syft) → 취약점 스캔(Grype/Trivy/osv) → alias 통합 → SQLite 저장**

까지 한 번에 돌립니다.

> 데모·실측 증거: [`../scan-demo`](../scan-demo)  
> 제품 코드(이 폴더): `oss4oss/`

---

## 0. 필요한 것

| 구분 | 필요 |
|------|------|
| **추천 (Docker)** | [Docker Desktop](https://www.docker.com/products/docker-desktop/) |
| 로컬 CLI (선택) | Python 3.10+, Git, Node.js(npm), 스캐너 바이너리 |

심사위원/팀원 공유는 **Docker 방법**을 먼저 보세요.

---

## 1. Docker로 설치·실행 (추천)

### 1-1. Docker Desktop 실행
- Windows에서 Docker Desktop을 켠다
- 고래 아이콘이 안정될 때까지 기다린다

### 1-2. 프로젝트 폴더로 이동
```powershell
cd C:\Users\<이름>\Desktop\opensource-contest\oss4oss
```

### 1-3. 이미지 빌드 + 서버 시작
```powershell
docker compose up --build -d
```
첫 빌드는 몇 분 걸릴 수 있다.

### 1-4. 서버 확인
브라우저에서 연다:

- Health: http://127.0.0.1:8000/health  
  → `{"status":"ok","service":"oss4oss"}` 이면 성공
- API 문서: http://127.0.0.1:8000/docs

또는:
```powershell
curl http://127.0.0.1:8000/health
docker compose exec api npm -v
```
`npm` 버전이 나오면 이미지에 Node도 정상 포함된 것.

### 1-5. 스캔 실행 (CLI)
```powershell
# npm 예시 (DVNA)
docker compose run --rm api oss4oss scan https://github.com/appsecco/dvna --eco npm

# PyPI 예시 (pygoat)
docker compose run --rm api oss4oss scan https://github.com/adeyosemanputra/pygoat --eco pypi
```

성공 시 예시 출력:
```
[oss4oss] prepare: npm install --package-lock-only (lock 생성)   # lock 없을 때만
[oss4oss] raw G/T/O = 63/64/63
[oss4oss] findings = 64
[oss4oss] scan_id=...
```

### 1-6. 스캔 실행 (웹 /docs)
1. http://127.0.0.1:8000/docs 접속
2. `POST /scan` → **Try it out**
3. body 예:
```json
{
  "repo": "https://github.com/adeyosemanputra/pygoat",
  "eco": "pypi"
}
```
4. **Execute** → 결과 JSON 확인 (1~3분 걸릴 수 있음)

### 1-7. 결과 확인
| 산출물 | 위치 |
|--------|------|
| DB | `oss4oss/data/oss4oss.db` |
| 원시 JSON/CSV | `oss4oss/raw/<프로젝트>/` |
| clone 소스 | `oss4oss/workspace/<프로젝트>/` |

DBeaver로 DB 보기:
1. New Connection → **SQLite**
2. Path = `...\oss4oss\data\oss4oss.db`
3. 테이블: `scan`, `component`, `vulnerability`, `finding`, `judgment`

### 1-8. 종료
```powershell
docker compose down
```

---

## 2. 로컬 설치 (Docker 없이, 선택)

### 2-1. 의존성
```powershell
cd ...\opensource-contest\oss4oss
python -m pip install -e .
```

`oss4oss` 명령이 안 되면:
```powershell
$env:Path = "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\Scripts;$env:Path"
```
또는:
```powershell
.\oss4oss.cmd scan <경로|URL>
python -m src.cli scan <경로|URL>
```

### 2-2. 스캐너 바이너리
기본 탐색 순서:
1. `oss4oss/bin/`
2. `../scan-demo/pipeline/bin/`
3. `OSS4OSS_BIN` 환경변수

필요 도구: Syft, Grype, Trivy, osv-scanner (+ npm은 Node.js)

### 2-3. 스캔
```powershell
oss4oss scan https://github.com/appsecco/dvna
oss4oss scan ..\scan-demo\vuln-projects\dvna\src
oss4oss scan ..\scan-demo\vuln-projects\pygoat\src --eco pypi
```

### 2-4. API만 로컬로
```powershell
python -m uvicorn src.api.main:app --reload --port 8000
```

---

## 3. 알아둘 점

1. **입력**: GitHub URL **또는** 로컬 경로  
2. **npm**: `package-lock.json`이 없으면 자동으로  
   `npm install --package-lock-only` (실패 시 `npm install`)  
3. **G/T/O**: Grype / Trivy / osv-scanner  
4. **DB 시간**: UTC (`Z`). 한국 시간은 +9시간  
5. **judgment** 테이블: 판정/근거는 비움 → 파트 2-A/2-B가 채움  

---

## 4. 폴더 구조

```
oss4oss/
├── docker-compose.yml      # docker compose up
├── Dockerfile              # 스캐너 + FastAPI + npm
├── pyproject.toml          # oss4oss CLI 등록
├── data/oss4oss.db         # 결과 DB
├── workspace/              # URL clone 소스
├── raw/                    # SBOM·스캐너 JSON
└── src/
    ├── cli/                # oss4oss scan
    ├── api/                # FastAPI
    ├── pipeline/           # 스캔·통합·적재
    └── db/                 # 스키마
```

---

## 5. 문제 해결

| 증상 | 해결 |
|------|------|
| `/docs` -102 / 연결 안 됨 | Docker Desktop 켜고 `docker compose up -d` |
| `npm: not found` (컨테이너) | `docker compose up --build -d --force-recreate` |
| Syft path resolve 실패 | 대상 폴더 존재 확인. 절대경로 사용 |
| `oss4oss` 명령 없음 | `pip install -e .` 또는 `.\oss4oss.cmd` |
| URL 스캔 G/T=0 (예전) | 최신 코드/이미지 사용 (lock 자동 생성) |

---

## 6. 팀 공유용 최소 명령 (복붙)

```powershell
cd C:\Users\<이름>\Desktop\opensource-contest\oss4oss
docker compose up --build -d
curl http://127.0.0.1:8000/health
docker compose run --rm api oss4oss scan https://github.com/appsecco/dvna --eco npm
```

브라우저: http://127.0.0.1:8000/docs
