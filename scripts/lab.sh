#!/usr/bin/env bash
# このコピー専用の Compose プロジェクトを操作する（起動・停止と削除・状態の表示）。
#   ./scripts/lab.sh up      # 起動（docker compose up -d --build）
#   ./scripts/lab.sh down    # 停止と削除（対象を表示して確かめてから docker compose down -v）
#   ./scripts/lab.sh ps      # 状態の表示
#   ./scripts/lab.sh logs    # ログの表示
#   ./scripts/lab.sh name    # このコピーのプロジェクト名を表示
# プロジェクト名は COMPOSE_PROJECT_NAME（無ければこのディレクトリの実パスから作る名前）。scripts/lab_env.sh を参照。
set -euo pipefail

cd "$(dirname "$0")/.."
# shellcheck source=scripts/lab_env.sh
source scripts/lab_env.sh

cmd="${1:-}"
case "$cmd" in
  name)
    echo "$COMPOSE_PROJECT_NAME"
    ;;
  up)
    lab_guard_project
    echo "project=${COMPOSE_PROJECT_NAME} dir=${LAB_DIR} ports=127.0.0.1:${LAB_PORT}/${LAB_OPS_PORT}"
    docker compose up -d --build
    ;;
  down)
    lab_guard_project
    echo "Removing Compose project '${COMPOSE_PROJECT_NAME}' of ${LAB_DIR} (containers, networks and volumes):"
    docker container ls -a --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" \
      --format '  container {{.Names}} ({{.Status}})'
    docker volume ls --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" --format '  volume {{.Name}}'
    docker network ls --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" --format '  network {{.Name}}'
    docker compose down -v --remove-orphans
    # 別のブランチの docker-compose.yml で消したとき（COMPOSE_PROJECT_NAME で前のブランチの名前を指定したとき）は、
    # そのファイルに無いネットワークやボリュームが残る。このプロジェクトのラベルが付いた残りを消す（使用中のものは docker が消さない）
    for _net in $(docker network ls -q --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}"); do
      docker network rm "$_net" >/dev/null && echo "  removed leftover network ${_net}" || echo "  WARN: could not remove network ${_net}" >&2
    done
    for _vol in $(docker volume ls -q --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}"); do
      docker volume rm "$_vol" >/dev/null && echo "  removed leftover volume ${_vol}" || echo "  WARN: could not remove volume ${_vol}" >&2
    done
    ;;
  ps)
    docker compose ps -a
    ;;
  logs)
    shift
    docker compose logs "$@"
    ;;
  *)
    echo "usage: ./scripts/lab.sh up|down|ps|logs|name" >&2
    exit 2
    ;;
esac
