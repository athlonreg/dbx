#!/usr/bin/env bash
# DBX Web 端到端冒烟（二次开发：多用户 + 数据隔离 + 审计）
#
# 用法：
#   cargo build -p dbx-web
#   bash scripts/secondary-dev/web-smoke.sh target/debug/dbx-web
#
# 它启动一个**真实**的 dbx-web 进程，用 curl 跑完 docs/secondary-dev/03-验收清单.md
# 的 1–7 节，逐项断言 HTTP 码与磁盘产物。
#
# 为什么要跑真实进程，而不止 cargo test：
#   axum 的路径语法错误（把 `{id}` 写成 `:id`）只会在**构建 Router 时 panic**，
#   `cargo check` 与普通单测都发现不了——服务一启动就崩。只有端到端才抓得到。
#
# 依赖：curl、jq、python3、shasum（macOS 自带）/ sha256sum（Linux）
set -u

BIN="${1:?usage: $0 <dbx-web-binary>}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/dbxs-XXXXXX")"
DATA="$WORK/data"
AUDIT="$WORK/audit"
PORT="${SMOKE_PORT:-39217}"
PORT2="${SMOKE_PORT2:-39218}"
BASE="http://127.0.0.1:$PORT"
BASE2="http://127.0.0.1:$PORT2"
LOG="$WORK/server.log"

mkdir -p "$DATA" "$AUDIT"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  [PASS] $1"; }
bad() { FAIL=$((FAIL+1)); echo "  [FAIL] $1"; }
expect_code() { if [ "$2" = "$3" ]; then ok "$1 (HTTP $3)"; else bad "$1 期望 HTTP $2 实得 $3"; fi; }
jqv() { jq -r "$1" 2>/dev/null; }
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a256 "$1" | awk '{print $1}'; else sha256sum "$1" | awk '{print $1}'; fi; }

echo "=== 启动 dbx-web (captcha=off) ==="
DBX_DATA_DIR="$DATA" \
DBX_PORT="$PORT" \
DBX_BIND_ADDR=127.0.0.1 \
DBX_WEB_CAPTCHA=off \
DBX_WEB_AUDIT_LOG=1 \
DBX_WEB_AUDIT_DIR="$AUDIT" \
"$BIN" > "$LOG" 2>&1 &
SRV=$!
SRV2=""
trap 'kill ${SRV:-} ${SRV2:-} 2>/dev/null' EXIT

for _ in $(seq 1 60); do
  curl -s -o /dev/null "$BASE/api/auth/check" 2>/dev/null && break
  sleep 1
done
echo "  服务 PID=$SRV  数据目录=$DATA  审计目录=$AUDIT"
echo "  启动日志:"; sed 's/^/    /' "$LOG" | tail -8

echo
echo "=== 1. 鉴权模式自检 ==="
C=$(curl -s "$BASE/api/auth/check")
echo "  check: $C"
MODE=$(echo "$C" | jqv '.mode')
SETUP=$(echo "$C" | jqv '.setup_required')
[ "$MODE" = "multi" ] && ok "1.1 mode=multi" || bad "1.1 mode=$MODE"
{ [ "$SETUP" = "true" ] || [ "$SETUP" = "True" ]; } && ok "1.1 setup_required=true" || bad "1.1 setup_required=$SETUP"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/connection/list" -H 'content-type: application/json' -d '{}')
expect_code "1.3 未登录访问 /connection/list" 401 "$CODE"

echo
echo "=== 2. 初始化管理员 ==="
# setup 的判定顺序是「先判空(409) → 验证码 → 密码强度(400)」。
# 故弱密码用例必须在**首次初始化之前**跑，否则会先撞 409。
# 弱密码不会建出用户，不影响随后的 2.1。
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/multi/setup" -H 'content-type: application/json' \
  -d '{"username":"zzz","password":"123"}')
expect_code "2.3 弱密码被拒（初始化前）" 400 "$CODE"
R=$(curl -s -w '\n%{http_code}' -X POST "$BASE/api/auth/multi/setup" -H 'content-type: application/json' \
  -d '{"username":"admin","password":"Admin@12345"}')
CODE=$(echo "$R" | tail -1); BODY=$(echo "$R" | sed '$d')
echo "  setup: HTTP $CODE  $BODY"
expect_code "2.1 首次初始化管理员" 201 "$CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/multi/setup" -H 'content-type: application/json' \
  -d '{"username":"admin9x","password":"Admin@12345"}')
expect_code "2.2 再次 setup（已有用户）" 409 "$CODE"

echo
echo "=== 3. 登录与防爆破 ==="
R=$(curl -s -w '\n%{http_code}' -c "$WORK/admin.jar" -X POST "$BASE/api/auth/multi/login" \
  -H 'content-type: application/json' -d '{"username":"admin","password":"Admin@12345"}')
CODE=$(echo "$R" | tail -1); BODY=$(echo "$R" | sed '$d')
echo "  login: HTTP $CODE  $BODY"
expect_code "3.1 正确密码登录" 200 "$CODE"
ADMIN_ID=$(echo "$BODY" | jqv '.user.id')
echo "  admin id = $ADMIN_ID"
case "$ADMIN_ID" in u_*) ok "3.1 user.id 形如 u_xxx" ;; *) bad "3.1 user.id=$ADMIN_ID" ;; esac
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/admin.jar" "$BASE/api/connection/list")
expect_code "3.1b 会话令牌可用于受保护端点" 200 "$CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/multi/login" \
  -H 'content-type: application/json' -d '{"username":"admin","password":"WrongPass@1"}')
expect_code "3.2 错误密码" 401 "$CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/multi/login" \
  -H 'content-type: application/json' -d '{"username":"nobody","password":"WrongPass@1"}')
expect_code "3.3 不存在用户名（与 3.2 同码）" 401 "$CODE"

echo
echo "=== 4. 用户管理（需管理员）==="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/admin.jar" -X POST "$BASE/api/auth/multi/users" \
  -H 'content-type: application/json' -d '{"username":"alice","password":"Alice@12345","role":"member"}')
expect_code "4.1 管理员创建 alice" 201 "$CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/admin.jar" -X POST "$BASE/api/auth/multi/users" \
  -H 'content-type: application/json' -d '{"username":"alice","password":"Alice@12345","role":"member"}')
expect_code "4.2 重复创建 alice" 409 "$CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/admin.jar" -X POST "$BASE/api/auth/multi/users" \
  -H 'content-type: application/json' -d '{"username":"ALICE","password":"Alice@12345","role":"member"}')
expect_code "4.3 创建 ALICE（大小写不敏感）" 409 "$CODE"
curl -s -c "$WORK/alice.jar" -o /dev/null -X POST "$BASE/api/auth/multi/login" \
  -H 'content-type: application/json' -d '{"username":"alice","password":"Alice@12345"}'
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/alice.jar" -X POST "$BASE/api/auth/multi/users" \
  -H 'content-type: application/json' -d '{"username":"x9","password":"Xx@123456","role":"member"}')
expect_code "4.4 普通成员建用户被拒" 403 "$CODE"

echo
echo "=== 5. 数据隔离（核心）==="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/alice.jar" -X POST "$BASE/api/connection/save" \
  -H 'content-type: application/json' \
  -d '{"configs":[{"id":"c-alice-1","name":"alice-db","db_type":"mysql","host":"127.0.0.1","port":3306,"username":"u","password":"p","database":"d"}]}')
expect_code "5.1 alice 建连接" 200 "$CODE"
A_LIST=$(curl -s -b "$WORK/alice.jar" "$BASE/api/connection/list")
echo "  alice 列表: $(echo "$A_LIST" | head -c 300)"
echo "$A_LIST" | grep -q "alice-db" && ok "5.2 alice 看到自己的连接" || bad "5.2 alice 列表无 alice-db"

curl -s -b "$WORK/admin.jar" -o /dev/null -X POST "$BASE/api/auth/multi/users" \
  -H 'content-type: application/json' -d '{"username":"bob","password":"Bob@123456","role":"member"}'
curl -s -c "$WORK/bob.jar" -o /dev/null -X POST "$BASE/api/auth/multi/login" \
  -H 'content-type: application/json' -d '{"username":"bob","password":"Bob@123456"}'
B_LIST=$(curl -s -b "$WORK/bob.jar" "$BASE/api/connection/list")
echo "  bob 列表(应空): $B_LIST"
[ "$B_LIST" = "[]" ] && ok "5.3 bob 看不到 alice 的连接" || bad "5.3 bob 竟看到: $B_LIST"

curl -s -b "$WORK/bob.jar" -o /dev/null -X POST "$BASE/api/connection/save" \
  -H 'content-type: application/json' \
  -d '{"configs":[{"id":"c-bob-1","name":"bob-db","db_type":"postgres","host":"127.0.0.1","port":5432,"username":"u","password":"p","database":"d"}]}'
B_LIST2=$(curl -s -b "$WORK/bob.jar" "$BASE/api/connection/list")
echo "  bob 再查: $(echo "$B_LIST2" | head -c 300)"
HAS_BOB=$(echo "$B_LIST2" | grep -c "bob-db")
HAS_ALICE=$(echo "$B_LIST2" | grep -c "alice-db")
[ "$HAS_BOB" -ge 1 ] && ok "5.4 bob 看到自己的连接" || bad "5.4 bob 看不到自己的"
[ "$HAS_ALICE" = "0" ] && ok "5.4 bob 列表无 alice 连接" || bad "5.4 bob 列表混入 alice"

USERS_JSON=$(curl -s -b "$WORK/admin.jar" "$BASE/api/auth/multi/users")
A_ID=$(echo "$USERS_JSON" | jqv '.[] | select(.username=="alice") | .id')
B_ID=$(echo "$USERS_JSON" | jqv '.[] | select(.username=="bob") | .id')
echo "  alice=$A_ID  bob=$B_ID"
test -f "$DATA/users/$A_ID/dbx.db" && ok "5.6 users/<alice>/dbx.db 存在" || bad "5.6 缺 alice 库"
test -f "$DATA/users/$B_ID/dbx.db" && ok "5.6 users/<bob>/dbx.db 存在" || bad "5.6 缺 bob 库"
if [ -f "$DATA/users/$A_ID/dbx.db" ] && [ -f "$DATA/users/$B_ID/dbx.db" ]; then
  HA=$(sha "$DATA/users/$A_ID/dbx.db")
  HB=$(sha "$DATA/users/$B_ID/dbx.db")
  [ "$HA" != "$HB" ] && ok "5.7 两用户库内容不同（物理隔离）" || bad "5.7 两库哈希相同"
fi
# 5.5 重登后数据仍在
curl -s -c "$WORK/alice2.jar" -o /dev/null -X POST "$BASE/api/auth/multi/login" \
  -H 'content-type: application/json' -d '{"username":"alice","password":"Alice@12345"}'
curl -s -b "$WORK/alice2.jar" "$BASE/api/connection/list" | grep -q "alice-db" \
  && ok "5.5 alice 重登后数据仍在（持久化）" || bad "5.5 重登后数据丢失"

echo
echo "=== 6. 会话与改密 ==="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/alice.jar" -X POST "$BASE/api/auth/multi/password" \
  -H 'content-type: application/json' -d '{"old_password":"Alice@12345","new_password":"Alice@99999"}')
expect_code "6.1 alice 改自己密码" 200 "$CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/multi/password" \
  -H 'content-type: application/json' -d '{"old_password":"x","new_password":"Yy@123456"}')
expect_code "6.5 未登录改密" 401 "$CODE"
# 改密实现是 revoke_user_except(current)：**当前**会话保留、**其它**会话失效。
# alice 用 alice.jar 改的密，故失效的是另一条 alice2.jar（5.5 建立）。
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/alice2.jar" "$BASE/api/connection/list")
expect_code "6.2 改密后其它会话失效" 401 "$CODE"
# 反向断言：当前会话仍有效，避免"改密把所有人踢掉"的误判。
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/alice.jar" "$BASE/api/connection/list")
expect_code "6.3 改密后当前会话仍有效" 200 "$CODE"

echo
echo "=== 7. 审计 ==="
# 先制造一条带 X-Forwarded-For 的失败登录：(a) 实证 client_ip 提取，
# (b) 作为「未认证也留痕」的样本（核对 7.2 / 7.2b）。
curl -s -o /dev/null -X POST "$BASE/api/auth/multi/login" \
  -H 'content-type: application/json' \
  -H 'X-Forwarded-For: 203.0.113.9, 10.0.0.1' \
  -d '{"username":"ghost","password":"Nope@12345"}'
AF=$(ls "$AUDIT"/audit-*.jsonl 2>/dev/null | head -1)
if [ -n "$AF" ]; then
  ok "7.1 审计文件已生成: $(basename "$AF")  ($(wc -l < "$AF" | tr -d ' ') 行)"

  # 多用户模式下真实 action 是 auth/multi/login（auth/login 是上游单用户端点）。
  grep -qE '"action":"auth/multi/login".*"outcome":"ok"' "$AF" \
    && ok "7.1 含 auth/multi/login 且 outcome=ok" || bad "7.1 缺成功登录条目"

  # 401 按 AuditOutcome::from_status 映射为 denied（denied=401/403，error=其它失败）。
  grep -qE '"action":"auth/multi/login".*"outcome":"denied".*"status":401' "$AF" \
    && ok "7.2 失败登录被记录（denied/401，未认证也留痕）" || bad "7.2 缺失败登录记录"
  grep -q '"user_id":"attempt:ghost"' "$AF" \
    && ok "7.2b 失败登录记下尝试用户名（attempt: 前缀）" || bad "7.2b 未记录尝试身份"

  grep -q '"action":"connection/' "$AF" && ok "7.3 含 connection/ 条目" || bad "7.3 缺 connection/ 条目"
  grep -q '"outcome":"denied"' "$AF" && ok "7.4 含越权 denied" || bad "7.4 缺 denied"

  # client_ip 取决于是否带反代头，故按"至少出现一条"断言（首行是 setup，无 IP 头）。
  python3 -c '
import sys,json
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
need=["ts","user_id","username","role","action","method","path","outcome","status","duration_ms"]
bad=[i for i,r in enumerate(rows) if any(k not in r for k in need)]
if bad:
    print("    缺字段行号:", bad[:5]); sys.exit(1)
with_ip=[r for r in rows if r.get("client_ip")]
print("    共 %d 条；其中带 client_ip 的 %d 条" % (len(rows), len(with_ip)))
if not with_ip:
    print("    警告: 无任何 client_ip（检查反代头解析）"); sys.exit(1)
print("    带 IP 样例:", with_ip[-1].get("client_ip"))
' "$AF" && ok "7.5 字段完整（含 client_ip）" || bad "7.5 字段缺失"

  grep -qiE 'Admin@12345|Alice@12345|Alice@99999|Bob@123456|Nope@12345|"password"' "$AF" \
    && bad "7.6 审计日志疑似泄露密码" || ok "7.6 审计日志无密码/请求体"
  python3 -c 'import sys,json;[json.loads(l) for l in open(sys.argv[1]) if l.strip()]' "$AF" \
    && ok "7.8 每行合法 JSON" || bad "7.8 JSONL 格式错误"
  echo "  审计样例(带 IP 行):"; grep '"client_ip"' "$AF" | tail -1 | sed 's/^/    /'
else
  bad "7.1 未生成审计文件"
fi

echo
echo "=== 7.7 关闭审计后重启：不产生审计文件，业务不受影响 ==="
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null
DATA2="$WORK/data2"; AUDIT2="$WORK/audit2"; mkdir -p "$DATA2" "$AUDIT2"
DBX_DATA_DIR="$DATA2" DBX_PORT="$PORT2" DBX_BIND_ADDR=127.0.0.1 \
DBX_WEB_CAPTCHA=off DBX_WEB_AUDIT_DIR="$AUDIT2" \
"$BIN" > "$WORK/server2.log" 2>&1 &
SRV2=$!
for _ in $(seq 1 60); do
  curl -s -o /dev/null "$BASE2/api/auth/check" 2>/dev/null && break
  sleep 1
done
C2=$(curl -s -o /dev/null -w '%{http_code}' "$BASE2/api/auth/check")
[ "$C2" = "200" ] && ok "7.7 关闭审计后服务正常启动（/auth/check 200）" || bad "7.7 服务未起来 ($C2)"
curl -s -X POST "$BASE2/api/auth/multi/setup" -H 'content-type: application/json' \
  -d '{"username":"admin","password":"Admin@12345"}' -o /dev/null
N2=$(ls "$AUDIT2"/audit-*.jsonl 2>/dev/null | wc -l | tr -d ' ')
[ "$N2" = "0" ] && ok "7.7 关闭审计后不产生审计文件（业务照常，零审计开销）" || bad "7.7 仍产生了 $N2 个审计文件"
kill "$SRV2" 2>/dev/null; wait "$SRV2" 2>/dev/null; SRV2=""

echo
echo "=================== 汇总 ==================="
echo "PASS=$PASS  FAIL=$FAIL"
echo "数据目录树:"; find "$DATA" -maxdepth 3 | sed "s|$DATA|  <data>|"
[ "$FAIL" = "0" ] && echo ">>> 全部通过" || echo ">>> 存在失败项"
exit $FAIL
