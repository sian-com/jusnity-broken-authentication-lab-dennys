# このコピー専用の Compose プロジェクト名と、接続先の照合（scripts/ のスクリプトから source する）。
#
# - docker-compose.yml にはプロジェクト名を固定で書かない。名前は環境変数 COMPOSE_PROJECT_NAME か、
#   無ければ「このディレクトリの実パス」から作る（jusnity-authlab-<ブランチ>-<実パスの SHA-256 先頭12桁>）。
#   同じマシンに置いた別のコピーとは名前が分かれるので、そちらのコンテナやボリュームには触れない。
# - lab_verify_target は、状態を変える操作の前に、2つの入口（LAB_PORT・LAB_OPS_PORT）の /ready が
#   同じ boot_id を返し、それがこのディレクトリの Compose プロジェクトの api コンテナと一致することを確かめる。
#
# 呼び出す側は、先にリポジトリの最上位へ cd しておくこと。

LAB_VARIANT="solution"
LAB_SERVICE_ID="jusnity-lab-member-migration"

for _lab_cmd in python3 docker; do
  if ! command -v "$_lab_cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: $_lab_cmd" >&2
    exit 1
  fi
done
if [[ ! -f docker-compose.yml ]]; then
  echo "ERROR: run from the repository root (docker-compose.yml not found in $(pwd))" >&2
  exit 1
fi

LAB_DIR="$(pwd -P)"
export LAB_PORT="${LAB_PORT:-18680}"
export LAB_OPS_PORT="${LAB_OPS_PORT:-18681}"
for _lab_port in "$LAB_PORT" "$LAB_OPS_PORT"; do
  if ! [[ "$_lab_port" =~ ^[0-9]{2,5}$ ]]; then
    echo "ERROR: LAB_PORT / LAB_OPS_PORT must be numbers (got '${_lab_port}')" >&2
    exit 1
  fi
done
if [[ "$LAB_PORT" == "$LAB_OPS_PORT" ]]; then
  echo "ERROR: LAB_PORT and LAB_OPS_PORT must differ" >&2
  exit 1
fi

if [[ -z "${COMPOSE_PROJECT_NAME:-}" ]]; then
  _lab_hash="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode("utf-8")).hexdigest()[:12])' "$LAB_DIR")"
  COMPOSE_PROJECT_NAME="jusnity-authlab-${LAB_VARIANT}-${_lab_hash}"
fi
if ! [[ "$COMPOSE_PROJECT_NAME" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
  echo "ERROR: COMPOSE_PROJECT_NAME='${COMPOSE_PROJECT_NAME}' is not a valid Compose project name" >&2
  exit 1
fi
export COMPOSE_PROJECT_NAME LAB_DIR LAB_SERVICE_ID

# このプロジェクト名のコンテナ（停止中を含む）が、すべてこのディレクトリから作られたものかを確かめる。
# 別のディレクトリのコンテナが混じっていれば、何も操作せずに止まる。
lab_guard_project() {
  python3 - <<'PY'
import json, os, subprocess, sys

project, lab_dir = os.environ["COMPOSE_PROJECT_NAME"], os.environ["LAB_DIR"]
p = subprocess.run(["docker", "container", "ls", "-a", "-q", "--filter", f"label=com.docker.compose.project={project}"],
                   capture_output=True, text=True)
if p.returncode != 0:
    print(f"ERROR: docker container ls failed: {p.stderr.strip()[-300:]}", file=sys.stderr)
    sys.exit(1)
for cid in p.stdout.split():
    q = subprocess.run(["docker", "inspect", "-f", "{{json .Config.Labels}}", cid], capture_output=True, text=True)
    if q.returncode != 0:
        print(f"ERROR: docker inspect {cid} failed: {q.stderr.strip()[-300:]}", file=sys.stderr)
        sys.exit(1)
    wd = (json.loads(q.stdout) or {}).get("com.docker.compose.project.working_dir", "")
    if not wd or os.path.realpath(wd) != lab_dir:
        print(f"ERROR: Compose project '{project}' has container {cid[:12]} from another directory ({wd!r}); "
              f"this copy is {lab_dir!r}. Nothing was changed. Set a different COMPOSE_PROJECT_NAME.", file=sys.stderr)
        sys.exit(1)
PY
}

# 2つの入口がこのディレクトリの Compose プロジェクトの api につながっているかを確かめる。
# 成功すると LAB_BOOT_ID を export する。
lab_verify_target() {
  local out
  out="$(python3 - <<'PY'
import json, os, subprocess, sys, time, urllib.request

project, lab_dir, service = os.environ["COMPOSE_PROJECT_NAME"], os.environ["LAB_DIR"], os.environ["LAB_SERVICE_ID"]
ports = {"public": os.environ["LAB_PORT"], "ops": os.environ["LAB_OPS_PORT"]}


def err(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def ready(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/ready", timeout=2) as r:
            d = json.loads(r.read().decode("utf-8"))
        return d if isinstance(d, dict) and d.get("service") == service else None
    except Exception:
        return None


def run(cmd):
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if p.returncode != 0:
        err(f"command failed (rc={p.returncode}): {' '.join(cmd[:5])} ...: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


print(f"=== [0] Checking the target (project={project}, ports {ports['public']}/{ports['ops']}, up to 40s) ===", file=sys.stderr)
got = {}
for _ in range(40):
    got = {k: ready(v) for k, v in ports.items()}
    if all(got.values()):
        break
    time.sleep(1)
for k, d in got.items():
    if not d:
        err(f"{service} did not become ready on 127.0.0.1:{ports[k]} ({k} entrance). Another service on this port, "
            "or the lab is not running (start it with ./scripts/lab.sh up)")
boot = {k: d.get("boot_id") for k, d in got.items()}
if not boot["public"] or boot["public"] != boot["ops"]:
    err(f"the two entrances reach different api processes (boot_id public={boot['public']!r} ops={boot['ops']!r})")

cids = {}
for svc in ("api", "gateway", "db"):
    ids = run(["docker", "container", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}",
               "--filter", f"label=com.docker.compose.service={svc}"]).split()
    if len(ids) != 1:
        err(f"expected exactly one running '{svc}' container in Compose project '{project}', found {len(ids)} "
            "(start this copy with ./scripts/lab.sh up)")
    labels = json.loads(run(["docker", "inspect", "-f", "{{json .Config.Labels}}", ids[0]])) or {}
    wd = labels.get("com.docker.compose.project.working_dir", "")
    if not wd or os.path.realpath(wd) != lab_dir:
        err(f"the '{svc}' container of project '{project}' was created from {wd!r}, not from this copy ({lab_dir!r})")
    cids[svc] = ids[0]

inner = run(["docker", "exec", cids["api"], "python3", "-c",
             "import json,urllib.request; print(json.load(urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=3)).get('boot_id',''))"])
if inner != boot["public"]:
    err(f"the entrances reach boot_id={boot['public']!r}, but the api container of this project reports {inner!r}")

bindings = json.loads(run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cids["gateway"]])) or {}
for cport, key in (("8080/tcp", "public"), ("8081/tcp", "ops")):
    b = bindings.get(cport) or []
    if not any(x.get("HostIp") == "127.0.0.1" and x.get("HostPort") == ports[key] for x in b):
        err(f"the gateway of project '{project}' does not publish {cport} on 127.0.0.1:{ports[key]} (bindings: {b})")

print(boot["public"])
PY
)" || exit 1
  export LAB_BOOT_ID="$out"
  echo "target: project=${COMPOSE_PROJECT_NAME} dir=${LAB_DIR} boot_id=${LAB_BOOT_ID} (both entrances, api/gateway/db of this copy)"
}
