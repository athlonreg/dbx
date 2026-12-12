#!/usr/bin/env bash
# DBX 二次开发：多架构 Web 镜像构建（linux/amd64 + linux/arm64）
#
# 用法：
#   bash scripts/secondary-dev/build-multiarch-image.sh              # 本地 OCI 归档，不推送
#   bash scripts/secondary-dev/build-multiarch-image.sh --push       # 推到天翼云 CRS（latest）
#   bash scripts/secondary-dev/build-multiarch-image.sh --push --tag-dir   # 另加 <版本>-<日期> 标签
#
# 设计要点：
#   1. 复用上游 deploy/Dockerfile —— 它已为多架构设计（前端/后端都跑在
#      $BUILDPLATFORM 上原生构建，后端用 cargo-zigbuild 交叉编译，不走 QEMU）。
#   2. 不改 Dockerfile —— 代理与镜像加速全部通过 build-arg / builder 配置注入。
#   3. **按架构串行构建**，与上游 CI 同构（上游 release.yml 的 docker job 用
#      matrix: [linux/amd64, linux/arm64]，每个架构一个 job、一次只编译一个架构）。
#      原因：两个架构的 dbx-web 收尾期会同时跑到最终 LTO 代，双份 rustc
#      （opt-level=s / lto=true / codegen-units=1）在 8 GiB 的 Docker VM 上
#      必然触发 ResourceExhausted 被内核 SIGKILL。
#      串行后各架构单独编译，峰值内存回到单份，随后用 manifest list 拼合。
#
# 前置（本机网络环境所需，一次性）：
#   docker buildx create --name dbx-multiarch --driver docker-container \
#     --driver-opt network=host --config <带 registry mirror 的 buildkitd.toml> --bootstrap
#
# 环境变量（覆盖默认值）：
#   REGISTRY    镜像仓库主机，默认 crs-dkjt-registry.crs-huadong1.ctyun.cn
#   REPO        仓库路径，     默认 library/dbx-multi-tenant
#   PLATFORMS   目标架构，     默认 linux/amd64,linux/arm64
#   BUILDER     buildx 构建器， 默认 dbx-multiarch
#   VER         版本号，       默认读 crates/dbx-web/Cargo.toml
#   BUILD_PROXY 构建期代理，   默认 http://proxy.orb.internal:8305（仅容器内可达）
set -u

cd "$(dirname "$0")/../.." || exit 1

REGISTRY="${REGISTRY:-crs-dkjt-registry.crs-huadong1.ctyun.cn}"
REPO="${REPO:-library/dbx-multi-tenant}"
PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"
BUILDER="${BUILDER:-dbx-multiarch}"
VER="${VER:-$(grep -m1 '^version' crates/dbx-web/Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')}"
DATE="$(date +%Y%m%d)"
BUILD_PROXY="${BUILD_PROXY:-http://proxy.orb.internal:8305}"

PUSH=0; TAG_DIR=0
for a in "$@"; do
  case "$a" in
    --push)    PUSH=1 ;;
    --tag-dir) TAG_DIR=1 ;;
    *) echo "未知参数: $a" >&2; exit 2 ;;
  esac
done

TAGS=(-t "$REGISTRY/$REPO:latest")
[ "$TAG_DIR" = 1 ] && TAGS+=(-t "$REGISTRY/$REPO:${VER}-${DATE}")

echo "仓库   : $REGISTRY/$REPO"
echo "架构   : ${PLATFORMS}（逐个串行构建）"
echo "构建器 : $BUILDER"
[ "$PUSH" = 1 ] && echo "标签   : ${TAGS[*]}" || echo "输出   : 本地 OCI 归档 /tmp/dbx-mt-*-${DATE}.tar"
echo "代理   : ${BUILD_PROXY}（构建期注入，产物零影响）"
echo

# 构建器不存在时给出明确指引，而不是让 buildx 抛晦涩错误。
if ! docker buildx inspect "$BUILDER" >/dev/null 2>&1; then
  echo "构建器 $BUILDER 不存在。先创建（已配 docker.io 镜像加速）：" >&2
  echo "  docker buildx create --name $BUILDER --driver docker-container \\" >&2
  echo "    --driver-opt network=host --config <带 registry mirror 的 buildkitd.toml> --bootstrap" >&2
  exit 2
fi

BUILD_ARGS=(
  --build-arg "http_proxy=$BUILD_PROXY"
  --build-arg "https_proxy=$BUILD_PROXY"
  --build-arg "HTTP_PROXY=$BUILD_PROXY"
  --build-arg "HTTPS_PROXY=$BUILD_PROXY"
)

PLIST=()
while IFS= read -r _p; do [ -n "$_p" ] && PLIST+=("$_p"); done < <(printf '%s\n' "$PLATFORMS" | tr ',' '\n')

# build_one 把当前平台的 metadata 文件路径写到这里，供函数外的循环读取 digest。
META_FILE=""

build_one() {  # $1 = 平台；$2 = 输出模式(push|oci)
  local platform="$1" mode="$2"
  local slug; slug="$(printf '%s' "$platform" | tr '/' '-')"   # linux/amd64 -> linux-amd64
  local log="/tmp/dbx-build-${slug}.log"
  local meta="/tmp/dbx-meta-${slug}.json"
  META_FILE="$meta"
  rm -f "$meta"

  local out
  if [ "$mode" = push ]; then
    # push-by-digest：不带 tag，只产出 digest，供最后组装 manifest list。
    out=(--output "type=image,name=$REGISTRY/$REPO,push-by-digest=true,name-canonical=true,push=true")
  else
    out=(--output "type=oci,dest=/tmp/dbx-mt-${slug}-${DATE}.tar,name=dbx")
  fi

  echo "==> 构建 ${platform}（日志 ${log}）" >&2
  # 用 PIPESTATUS 取 buildx 自身的退出码：管道末段是 tail，否则会掩盖失败。
  docker buildx build \
      --builder "$BUILDER" \
      --platform "$platform" \
      "${BUILD_ARGS[@]}" \
      -f deploy/Dockerfile \
      --provenance=false \
      --metadata-file "$meta" \
      "${out[@]}" \
      . 2>&1 | tee "$log" | tail -n 25
  local rc="${PIPESTATUS[0]}"
  if [ "$rc" != 0 ]; then
    echo "!! ${platform} 构建失败（exit ${rc}），完整日志见 ${log}" >&2
    return 1
  fi
  return 0
}

if [ "$PUSH" = 1 ]; then
  if [ "${#PLIST[@]}" = 1 ]; then
    # 单架构：直接打标签推送，无需组装 manifest。
    echo "==> 单架构推送 ${PLIST[0]}" >&2
    docker buildx build \
      --builder "$BUILDER" --platform "${PLIST[0]}" \
      "${BUILD_ARGS[@]}" -f deploy/Dockerfile \
      "${TAGS[@]}" --provenance=false \
      --output "type=image,push=true" . || exit 1
  else
    DIGESTS=()
    for p in "${PLIST[@]}"; do
      build_one "$p" push || exit 1
      d="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["containerimage.digest"])' "${META_FILE}" 2>/dev/null)"
      [ -n "$d" ] || { echo "!! 未能从 ${META_FILE} 读到 digest" >&2; exit 1; }
      DIGESTS+=("$REGISTRY/$REPO@${d}")
      echo "    -> ${p} digest ${d}" >&2
    done

    echo "==> 组装 manifest list（${#DIGESTS[@]} 个架构）" >&2
    docker buildx imagetools create "${TAGS[@]}" "${DIGESTS[@]}" || exit 1
  fi
else
  for p in "${PLIST[@]}"; do
    build_one "$p" oci || exit 1
  done
  [ "${#PLIST[@]}" -gt 1 ] && echo "==> 分架构归档已生成（/tmp/dbx-mt-*-${DATE}.tar）；如需单文件多架构索引，用 skopeo copy --all 或 buildx imagetools 从仓库侧拼合" >&2
fi

echo
echo "完成。"
if [ "$PUSH" = 1 ]; then
  echo "  $REGISTRY/$REPO:latest 及同批次标签已可用（多架构 manifest，docker pull 自动选平台）"
  echo "  校验：skopeo inspect --raw docker://$REGISTRY/$REPO:latest"
else
  ls -lh /tmp/dbx-mt-*-${DATE}.tar 2>/dev/null
fi
