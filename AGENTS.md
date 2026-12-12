# AGENTS.md

本仓库是 [DBX](https://github.com/t8y2/dbx) 的**二次开发分支**（Fork：`athlonreg/dbx`），
在官方代码之上增加 **Web 端多用户账号体系** 与 **审计** 两项能力。

> **给 AI 助手 / 协作者的一句话**：本仓库的首要约束是**让上游更新同步保持低成本**。
> 新增能力一律以「独立 crate + 接缝文件」承载，禁止改动上游既有实现逻辑。
> 动手前先读第 3 节「接缝地图」。

---

## 1. 仓库定位与硬性约束

### 1.1 这是什么

| 项 | 值 |
| --- | --- |
| 上游 | `https://github.com/t8y2/dbx`（Apache-2.0） |
| 本 Fork | `https://github.com/athlonreg/dbx` |
| 上游基线 | `c08d1f8`（`feature/multi-tenant-web` 的直接父提交） |
| 开发分支 | `feature/multi-tenant-web`（**上游之上单个提交**） |
| 技术栈 | Rust + Tauri 2 + Vue 3；Web 端为 `axum` 0.8 服务（crate `dbx-web`，二进制 `dbx-web`） |

> **分支结构**：`feature/multi-tenant-web` 的父提交就是上游 `c08d1f8`，其上只有一个提交。
> 因此 `git diff c08d1f8...HEAD` 精确等于本项目的全部改动（当前：26 文件，+4090 / −5）。
> 其中 −5 行是 3 处必要的改写（`members` 行、3 行 layer 链、1 行 `with_conn`），
> 都保证「未启用新能力时行为与上游等价」。
> **不要**在本分支上堆叠多个提交——每个功能一个提交会破坏「一眼看清全部改动」这个性质。

### 1.1 首次检出注意：CRLF

上游对部分文件（`.bat`、`.java` 等）以 **CRLF** 形式存储，且 `.gitattributes`
未对它们强制归一化。若本地 `core.autocrlf` 为 `input`/`true`，`git add` 会把 CRLF 转成 LF，
使这些文件与上游产生**假差异**（内容相同，仅换行符不同），污染整个 diff。

```bash
# 检出后先确认
git config core.autocrlf      # 期望：false
# 若不是：
git config core.autocrlf false
```

### 1.2 硬性约束（不可违反）

1. **只操作本 Fork**。不向 `t8y2/dbx` 提交任何代码、不提 PR、不推送分支。
   所有改动最终落在 `athlonreg/dbx`。
2. **不修改上游既有实现逻辑**。允许的改动只有两类：
   - **新增文件**（新 crate、新接缝模块）；
   - 在既有文件里做**追加式**挂载（加 `mod`、加字段、加 `.merge()`、加 `.layer()`）。
   若确需改写既有语句，必须保证「未启用新能力时行为与上游逐字节等价」。
3. **不改动上游的 `README*`、`docs/`（上游部分）、`CONTRIBUTING*`**。
   本项目的文档写在 `docs/secondary-dev/`。
4. **不引入对上游 crate 的反向依赖**。新增 crate 必须是零 workspace 依赖的叶子节点
   （见 `crates/dbx-auth`、`crates/dbx-audit`）。
5. **提交粒度**：一个逻辑改动一个提交，提交信息用英文，首行 ≤ 72 字符。

---

## 2. 目录导航

```text
dbx/
├── crates/
│   ├── dbx-auth/                  # [新增] 多用户认证核心（零 workspace 依赖）
│   │   └── src/
│   │       ├── identity.rs        #   Role / UserStatus / User 模型
│   │       ├── password.rs        #   Argon2id 哈希与强度校验
│   │       ├── session.rs         #   进程内会话表（token → Session）
│   │       ├── store.rs           #   UserStore trait + UserStoreExt + 内存实现
│   │       └── error.rs           #   AuthError
│   ├── dbx-audit/                 # [新增] 审计核心（零 workspace 依赖）
│   │   └── src/
│   │       ├── event.rs           #   AuditEvent / AuditOutcome
│   │       ├── filter.rs          #   审计范围判定 is_audited_action(method, path)
│   │       ├── sink.rs            #   按天分文件的有界异步落盘器
│   │       └── lib.rs             #   脱敏工具 fingerprint / mask_inline_secrets
│   ├── dbx-core/
│   │   └── src/
│   │       ├── multi_tenant.rs    # [新增] owner 上下文 + TenantLayout
│   │       └── persistence/
│   │           └── storage.rs     # [改] with_conn 增加按 owner 路由
│   └── dbx-web/
│       └── src/
│           ├── auth_multi.rs      # [新增] 多用户路由 + 鉴权中间件 + check 分流
│           ├── audit_middleware.rs# [新增] 审计中间件
│           ├── user_store_sqlite.rs # [新增] UserStore 的 SQLite 实现
│           ├── state.rs           # [改] WebState 增加 multi_user / audit 字段
│           └── main.rs            # [改] 挂载路由与中间件；/auth/check 指向 auth_multi::check
├── apps/desktop/src/
│   ├── lib/auth/authMode.ts       # [新增] 前端唯一接缝：模式保存 + 端点映射
│   ├── lib/startup/startupAuthentication.ts  # [改] 探测模式 + logout 分流
│   ├── components/auth/LoginPage.vue         # [改] 多用户用户名输入 + 端点分流
│   └── components/editor/EditorSettingsDialog.vue  # [改] 改密端点分流
├── docs/secondary-dev/            # 本项目的设计文档（不含上游文档）
└── AGENTS.md                      # 本文件
```

---

## 3. 接缝地图（改动前必读）

「接缝」= 上游代码里**稳定且收敛**的接入点。本项目的所有能力都挂在这些点上。

### 3.1 数据隔离接缝：`Storage::with_conn`

**文件**：`crates/dbx-core/src/persistence/storage.rs`

这是全项目**最重要的接缝**。上游 `Storage` 有 188 个公开业务方法，但它们
**无一例外**都经由私有方法 `with_conn` 访问 SQLite：

```text
188 个业务方法 ──▶ with_conn(&self, f) ──▶ SqliteHandle.with_connection(f)
```

因此只需在 `with_conn` 里按当前 owner 选择连接句柄，即可覆盖**全部**持久化数据：

```rust
async fn with_conn<T, F>(&self, f: F) -> Result<T, String> {
    let tenant = self.tenant_handle().await?;   // 新增：解析 owner
    let db = match tenant {
        Some(handle) => handle,                  // 用户独立库
        None => self.db.clone(),                 // 默认库（上游行为）
    };
    tokio::task::spawn_blocking(move || db.with_connection(f)).await...
}
```

**验证方式**：`grep -n "self\.db" crates/dbx-core/src/persistence/storage.rs`
应只有 **2 处**（`init_schema` 与 `with_conn`）。若上游改动了这个数字，
说明接缝发生了位移，需要重新评估（见第 5 节）。

### 3.2 owner 上下文接缝：`task_local`

**文件**：`crates/dbx-core/src/multi_tenant.rs`

```rust
tokio::task_local! { static USER_OWNER: Option<String>; }
pub async fn with_user_owner<F, T>(owner: Option<String>, future: F) -> T
pub fn current_user_owner() -> Option<String>
```

请求进入时由 `auth_multi::middleware` 注入，业务层通过 `current_user_owner()` 读取。
用 `task_local` 而非显式传参，是为了**不改动任何既有函数签名**。

> **两种 owner 不可混淆**
> | 语义 | 值 | 用途 | 注入点 |
> | --- | --- | --- | --- |
> | 凭据 owner | 会话 token | 隔离 `save_password=false` 连接的临时密码 | `session_credentials::with_credential_owner` |
> | 用户 owner | 用户 ID (`u_xxx`) | 隔离业务数据 | `multi_tenant::with_user_owner` |
>
> 同账号多端登录 = 多 token 共享同一份业务数据。

### 3.3 认证接缝：`auth_multi::middleware`（二选一）

**文件**：`crates/dbx-web/src/main.rs`（约 1700 行处）

上游的 `auth::auth_middleware` 与新增的 `auth_multi::middleware` 是**互斥**关系：

```rust
let api = if web_state.multi_user.is_some() {
    api.layer(from_fn_with_state(web_state.clone(), auth_multi::middleware))
} else {
    api.layer(from_fn_with_state(web_state.clone(), auth::auth_middleware))
}
```

不叠加的原因：上游单密码语义产出的 token 不在多用户的 `SessionStore` 里，
两个中间件串联只会互相否决。**上游 `auth.rs` 本身零改动。**

### 3.4 审计接缝：图层顺序

审计层必须挂在鉴权层**之后**，否则拿不到已认证身份：

```text
migration_gate ─▶ demo_mode_gate ─▶ auth ─▶ audit ─▶ 业务处理器
```

**记录范围**：由 `dbx_audit::is_audited_action(method, path_suffix)` 判定，
按命名空间分类而非手写白名单——写操作默认全记录，只排除确定只读的路径，
敏感读（`export/`、`cloud-sync/`、`migration/`、`database-backups/`）额外纳入。
`filter.rs` 里有一条**护栏测试** `classification_matches_real_route_surface`：
它解析 `main.rs` 的真实路由表，断言「路径含写动词 ⇒ 必被审计」，防止规则与真实
API 面脱节（历史上就因白名单失配导致 200+ 写路由漏审）。

**唯一例外**：登录/初始化端点（`auth/login`、`auth/setup` 及其 `auth/multi/*` 版本）
在**未认证**时也记录，且只从请求体取 `username`（密码永不读取），身份写成
`attempt:<用户名>`。否则「登录失败」这类最需留痕的事件将永远进不了日志。

---

## 4. 上游同步流程

### 4.1 标准流程

> **前置提醒**：本仓库是**浅克隆**（`.git/shallow` 非空），本地 `main`
> 与 `origin/main` 在本地看不到共同祖先。因此**不要**用
> `git merge --ff-only origin/main`（会报 `refusing to merge unrelated
> histories`），也**不要**用 `git rebase main`（会全量冲突到基线提交）。
> 一律按下述 `branch -f + rebase --onto` 写法。

```bash
# 0) 记录当前基线 SHA（下一步 rebase --onto 要用）
OLD_BASE=$(git rev-parse HEAD~1)   # 当前 HEAD 的父提交 = 同步前的上游基线

# 1) 取上游最新提交
gh api repos/t8y2/dbx/commits/main --jq '.sha'

# 2) 在 Fork 上做 fast-forward（GitHub 服务端合并，不需要本地 git 网络）
gh api -X POST repos/athlonreg/dbx/merge-upstream \
  -f branch=main

# 3) 拉取 Fork 最新 main，并让本地 main 直接对齐远端 tip
#    （浅克隆下不能用 merge --ff-only，用 branch -f 强制对齐）
git config core.autocrlf false
TOKEN=$(gh auth token)
git -c http.version=HTTP/1.1 fetch \
  "https://x-access-token:${TOKEN}@github.com/athlonreg/dbx.git" \
  main:refs/remotes/origin/main
git branch -f main origin/main

# 4) 用 rebase --onto 把二次开发分支挂到新 main 上
#    显式指定「新基底 = origin/main」「旧基底 = 同步前的父提交」，
#    不依赖本地看不到的祖先链，因此绕过浅边界
git rebase --onto origin/main "$OLD_BASE" feature/multi-tenant-web

# 5) 验证「零损伤」：patch 应与同步前逐字节一致
git diff --stat origin/main...feature/multi-tenant-web
# 期望：文件数/增删行数与同步前完全相同

# 6) 验证接缝未位移（关键！见 4.3），再跑编译
cargo check -p dbx-core -p dbx-web
```

**判定同步成功（零损伤）的三条硬指标**：
1. `rebase` 无冲突（或仅在 4.2 列出的已知位置有冲突）。
2. `git diff --stat <新上游>...HEAD` 的**文件数与增删行数**与同步前一致。
3. `git diff <新上游>...HEAD > new.patch` 与同步前的 patch 用 `diff -q` 比较**无差异**。

### 4.2 冲突处置优先级

rebase 若产生冲突，按以下优先级处理：

1. **新增文件冲突**（`crates/dbx-auth/**` 等）：
   通常说明上游也加了同名 crate。**改我们的文件名**，不要动上游。

2. **`Cargo.toml` / `members` 冲突**：
   取上游版本，再把我们的两个成员名单追加回去。上游 `members` 经常变动，
   直接接受上游顺序、末尾补我们的条目。

3. **`main.rs` / `state.rs` 追加点冲突**：
   这是最可能的冲突位置。特征是「我们加了 `multi_user` / `audit` 字段或 layer」。
   处置：**保留上游全部内容，把我的追加块重新贴到新的位置**。
   我方的追加块都有 `// 二次开发接缝：` 前缀，便于定位。

4. **`storage.rs::with_conn` 冲突**（最危险）：
   若上游重构了 `with_conn`，先看第 5 节「接缝位移检测」。

### 4.3 接缝自检脚本

同步上游后**必须**执行，确认接缝仍成立：

```bash
# 1) Storage 的连接入口是否仍然收敛（只数代码引用，排除注释里提到的 self.db）
grep -n "self\.db" crates/dbx-core/src/persistence/storage.rs | grep -vE "^[0-9]+: *//" | wc -l
#    期望：2（`self.db.with_connection` 与 `self.db.clone()`）。变了就要重看 with_conn。

# 2) 业务方法是否仍全部经由 with_conn
grep -c "with_conn" crates/dbx-core/src/persistence/storage.rs
#    期望：远大于 2（大部分业务方法调用它）。

# 3) 上游 auth 中间件是否仍在
grep -n "pub async fn auth_middleware" crates/dbx-web/src/auth.rs

# 4) 图层链的挂载点是否仍在
grep -n "from_fn_with_state(web_state.clone(), auth::auth_middleware)" crates/dbx-web/src/main.rs
#    期望：命中（在 if/else 的 else 分支里）。

# 5) 编译
cargo check -p dbx-core -p dbx-web

# 6) 登录防爆破策略是否与上游一致
grep -n "MAX_ATTEMPTS\|LOCKOUT_SECS" crates/dbx-web/src/auth.rs crates/dbx-web/src/auth_multi.rs
#    auth.rs 与 auth_multi.rs 必须同为 5 / 60。上游改了就要同步接缝里的副本。

# 7) /auth/check 是否仍指向多用户分流器（唯一的模式探测入口）
grep -n 'route("/auth/check", get(auth_multi::check))' crates/dbx-web/src/main.rs
#    期望：命中。若上游改了 `/auth/check` 的 handler，见第 6.4 节与第 5 节。

# 8) 前端接缝是否仍存在（默认 single + 端点映射表）
grep -n "MULTI_ENDPOINT_OVERRIDES" apps/desktop/src/lib/auth/authMode.ts
#    期望：命中。前端新增多用户端点时必须同时更新映射表。
```

---

## 5. 接缝位移检测

「接缝位移」= 上游重构导致接入点不再成立。以下是历史已知的位移模式与应对。

| 位移模式 | 现象 | 应对 |
| --- | --- | --- |
| `with_conn` 被重构或改名 | 自检脚本第 1 项 ≠ 2 | 找到新的唯一连接入口，把 owner 路由逻辑搬过去；若上游改成每方法直连，改为包装 `SqliteHandle` |
| `Storage` 增加新的构造点 | 编译报「missing field `tenant_dbs`」 | 在每个构造点补 `tenant_dbs: Arc::new(Mutex::new(HashMap::new()))` |
| `SCHEMA_STATEMENTS` 改名 | `tenant_handle` 编译失败 | 找到新的 schema 常量名；或改为复用上游的 schema 初始化函数 |
| 上游引入多用户（PR #15069 / #5842） | `auth.rs` 语义变化 | **优先评估改用上游实现**，删除我们的 `auth_multi`，只保留审计与数据隔离 |
| WebState 字段重排 | 构造 `WebState{..}` 报错 | 保留上游字段，把我的 `multi_user` / `audit` 追加到新位置 |

### 关注的上游 PR

同步时优先检查这三个是否已合并——它们会直接改变本项目的前提：

- **#15069**：多认证框架（local / LDAP / OIDC / proxy-header），新增 `crates/dbx-auth`。
  **与本项目 crate 同名**，若合并需先重命名我们的 crate（如 `dbx-multiuser`）。
- **#5842**：简单多用户登录（`DBX_USERNAME` 环境变量）。
- **#14516**：Web 审计日志（`DBX_WEB_AUDIT_LOG`）。
  **环境变量与本项目冲突**，若合并需改我们的变量名。

---

## 6. 二次开发约定

### 6.1 新增代码放置规则

| 内容 | 位置 | 约束 |
| --- | --- | --- |
| 可独立测试的核心逻辑 | `crates/dbx-*/` 新 crate | 零 workspace 依赖 |
| 与上游的胶水层 | `crates/dbx-web/src/*_multi.rs` 等 | 文件名带语义后缀，便于识别 |
| 核心模块的接入点 | `crates/dbx-core/src/multi_tenant.rs` | 集中一处，不散落 |

### 6.2 注释规范

接缝处的注释必须回答「为什么」而非「是什么」，并包含：
- 这段代码替代/绕过了上游的什么行为；
- 未启用时的行为是否与上游等价；
- 上游同步时这里是否需要人工检查。

统一用 `// 二次开发接缝：` 或 `/// # 二次开发接缝：` 作为前缀，便于 `grep` 定位。

### 6.3 数据隔离约定

- 用户表在**全局库**（`dbx.db` 的 `web_users` 表）：登录时需先查它才知道是谁。
- 业务数据在**每用户库**（`users/<user_id>/dbx.db`）：按 owner 路由。
- `<user_id>` 必须通过 `multi_tenant::is_safe_user_id()` 校验（`[A-Za-z0-9_-]`，≤64 字符），
  **因为它会被拼接进文件路径**。这是防路径穿越的硬性检查，不可省略。

### 6.4 新增路由与前端接缝

多用户路由统一挂在 `/auth/multi/*` 前缀下，与上游 `/auth/*` 并存，
避免与上游路由表冲突。

**唯一的模式探测入口是 `/auth/check`**（不是 `/auth/multi/check`）。
原因：上游 `auth_middleware` 的白名单只放行 `auth/login | auth/setup |
auth/check | auth/captcha`，**不含** `auth/multi/*`。因此单用户模式下
`/auth/multi/check` 会撞中间件返回 401，无法用于探测。

做法：`main.rs` 把 `/auth/check` 指向 `auth_multi::check`，该函数在
**禁用多用户时原样委托**上游 `auth::check`（语义零漂移），仅额外附加一个
`mode` 字段：

| `mode` | 含义 | 前端行为 |
| --- | --- | --- |
| `"single"` | 上游单密码模式 | 全部走 `/auth/*`（默认，零改动） |
| `"multi"` | 二次开发多用户模式 | login/setup/logout/change-password 改走 `/auth/multi/*` |

**前端接缝只有一个文件**：`apps/desktop/src/lib/auth/authMode.ts`。
它保存探测到的模式（默认 `"single"`，字段缺失/类型异常/网络失败一律保持
单用户），并提供 `authEndpoint(path)` 做端点映射。改动点仅三处：
`startupAuthentication.ts`（记录模式 + logout 分流）、`LoginPage.vue`
（多用户模式的用户名输入 + login/setup 分流）、`EditorSettingsDialog.vue`
（改密分流）。**上游前端文件只做追加式改动，不新增/删除既有键。**

### 6.5 新增 crate 必须同步镜像构建清单（硬性）

`deploy/Dockerfile` 第 2 阶段为最大化缓存，**逐个列出**要 `COPY` 的
`Cargo.toml` 并给每个 crate 打占位 stub：

```dockerfile
COPY crates/dbx-auth/Cargo.toml crates/dbx-auth/    # ← 新增 crate 必须在此追加
COPY crates/dbx-audit/Cargo.toml crates/dbx-audit/
```

根 `Cargo.toml` 的 `members` 声明了哪些 crate，Dockerfile 就**必须**覆盖哪些。
漏掉任何一个，`cargo metadata` 会直接失败（已实测）：

```
error: failed to load manifest for workspace member `.../crates/xxx`
```

⇒ 镜像在**首次编译处即崩**，构建根本走不完。这个错误只在 `docker build`
时出现，`cargo check`/`cargo test` 在本机全部正常，因此极易漏掉。

**护栏检查（新增 crate 或改 `members` 后必跑）**：

```bash
python3 - <<'PY'
import re
root = open('Cargo.toml').read()
members = [x.strip().strip('"') for x in re.search(r'members\s*=\s*\[(.*?)\]', root, re.S).group(1).split(',') if x.strip()]
docker = open('deploy/Dockerfile').read()
copied = {c[1] for c in re.findall(r'^COPY\s+\S+/Cargo\.toml\s+(\S+)/', docker, re.M)}
missing = [m for m in members if m not in copied]
print("缺:", missing) if missing else print("OK: workspace members 全部被 Dockerfile 覆盖")
PY
```

期望 `OK`。有 `缺:` 就把对应行追加进 `deploy/Dockerfile`（**追加式**，不重排既有行）。
注意 Dockerfile 里还有一处 `RUN ... for crate in ...` 的 stub 列表，新增的
lib-only crate 需在紧随其后的 `RUN mkdir -p ... ` 段里补占位 `lib.rs`。

> 关键约定：`authMode` 默认值是 `"single"`，意味着任何"上游原样"的响应
> （无 `mode` 字段）都会停留在上游路径。桌面端与未打补丁的 Web 端行为不变，
> 上游前端测试无需改动即可通过。

### 6.6 多架构镜像构建（按架构串行 + manifest list）

复用上游 `deploy/Dockerfile`，不改它——代理与镜像加速全部走 build-arg /
builder 配置。脚本：`scripts/secondary-dev/build-multiarch-image.sh`。

```bash
# 只出本地 OCI 归档，不推送
bash scripts/secondary-dev/build-multiarch-image.sh

# 推到天翼云 CRS（latest + <版本>-<日期>）
REGISTRY=crs-dkjt-registry.crs-huadong1.ctyun.cn REPO=library/dbx-multi-tenant \
  bash scripts/secondary-dev/build-multiarch-image.sh --push --tag-dir
```

**必须按架构串行构建，一次只编一个平台**（脚本已内置）。这与上游 CI 同构：
上游 `release.yml` 的 `docker` job 用 `matrix: [linux/amd64, linux/arm64]`，
每个架构独立一个 job、push-by-digest，最后 `docker buildx imagetools create`
拼成 manifest list。原因已实测：两个架构各自进入 `dbx-web` 的最终 LTO 代
（`opt-level=s` / `lto=true` / `codegen-units=1`），双份 rustc 并发在 8 GiB
的 Docker VM 上必然内存耗尽，被内核 SIGKILL：

```
error: could not compile `dbx-web` (bin "dbx-web")  (signal: 9, SIGKILL)
ResourceExhausted: process "cargo zigbuild ..." cannot allocate memory
```

串行后峰值内存回到单份，随后用 manifest list 拼合，效果与并行构建一致。

**前置（本机一次性）**：`buildx` 的 `docker-container` 驱动**不读** daemon 的
`registry-mirrors`，拉基础镜像会 EOF；必须给 builder 显式配镜像源：

```bash
cat > /tmp/buildkitd.toml <<'TOML'
[registry."docker.io"]
  mirrors = ["xuanyuan.cloud", "docker.m.daocloud.io"]
TOML
docker buildx create --name dbx-multiarch --driver docker-container \
  --driver-opt network=host --bootstrap --config /tmp/buildkitd.toml
```

**本机网络环境**：构建容器内访问境外 HTTPS（crates.io、deb.debian.org）不通，
须经 `--build-arg http_proxy=...` 注入代理（脚本默认
`http://proxy.orb.internal:8305`，仅容器内可达）；或把 Cargo 镜像指到国内源。
代理只在构建期生效，产物不受影响。

**非 amd64 主机构建 amd64 目标：字体库缺失（已修，`deploy/Dockerfile`）**

`deploy/Dockerfile` 的依赖段隐含假设构建主机是 amd64——上游 CI 的
`ubuntu-latest` 恰好总是 amd64，所以从未暴露。在 arm64 开发机上构建
`linux/amd64` 时，`FROM --platform=$BUILDPLATFORM` 拉的是 arm64 版
`rust:1-bookworm`，只带 `/usr/lib/aarch64-linux-gnu/` 的字体库，
`/usr/lib/x86_64-linux-gnu/` 下没有 `libfontconfig.so`。链接搜索列表里
x86_64 目录虽排在 aarch64 之前（前者来自 Dockerfile 的 `RUSTFLAGS -L native=`，
后者来自 `yeslogic-fontconfig-sys` 的 build.rs 回退），却因目录为空而落到
aarch64 的 `.so`，在 `dbx-web` 收尾链接处报：

```
ld.lld: error: /usr/lib/aarch64-linux-gnu/libfontconfig.so is incompatible with elf_x86_64
```

判据：`cargo check`/单测全绿，只有 Docker 收尾链接处失败；且**按架构串行**
时 amd64 目标失败、arm64 目标成功（arm64 主机自带 aarch64 库）。

修法是**追加式**新增一层（在 `find crates/ -name '*.rs' -exec touch {} +`
之后、最终 `cargo zigbuild` 之前），按 `$TARGETARCH` 补齐缺失的目标库；
已存在则整段跳过，因此在 amd64 主机（含全部上游 CI）上完全幂等：

```dockerfile
RUN case "$TARGETARCH" in \
      amd64) extra_arch=x86_64-linux-gnu; add_arch=amd64 ;; \
      arm64) extra_arch=aarch64-linux-gnu; add_arch=arm64 ;; \
      *) echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && if [ ! -e "/usr/lib/$extra_arch/libfontconfig.so" ]; then \
         dpkg --add-architecture "$add_arch" \
         && apt-get update \
         && apt-get install -y --no-install-recommends \
              "libfontconfig-dev:$add_arch" "libfreetype-dev:$add_arch" \
         && rm -rf /var/lib/apt/lists/*; \
       fi
```

位置必须在**预编译段之后**：放前面会让缓存键失效，白白重跑约 20 分钟的
三方依赖编译；放在此处只失效最末一层（本来每次必跑），依赖缓存全数保住
（实测该轮 `#51–#64` 全部 CACHED）。

**推送目标**：天翼云 CRS 前置 WAF 会拦截请求体里含 `file:///` 的层（LFI 规则），
表现为 `403` + HTML 拦截页；仅 config/attestation 层被拦。`--provenance=false`
可避开 attestation 层，config 层命中时用
`~/.workbuddy/skills/skopeo-image-sync/scripts/ctyun_waf_push.py` 补传。

---

## 7. 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `DBX_WEB_AUDIT_LOG` | 未设置（关闭） | 设为 `1` 开启审计 |
| `DBX_WEB_AUDIT_DIR` | `<data_dir>/audit` | 审计日志目录 |
| `DBX_SESSION_IDLE_TIMEOUT_MINUTES` | 不超时 | 多用户会话空闲超时（分钟） |
| `DBX_WEB_COOKIE_SECURE` | 未设置 | 上游既有；反代 TLS 部署设为 `1` |

---

## 8. 验证清单

改动后按顺序执行：

```bash
# 1) 编译（先核心，再 Web）
cargo check -p dbx-auth -p dbx-audit
cargo check -p dbx-core
cargo check -p dbx-web

# 2) 单元测试
cargo test -p dbx-auth
cargo test -p dbx-audit

# 2b) Web 测试：必须加大测试线程栈！
#     上游 routes/connection.rs 的 connect_db 系列测试是深层 async future，
#     在默认 2MB/8MB 栈下会 stack overflow（SIGABRT "has overflowed its stack"）。
#     这是**上游既有**问题，已在纯净基线 28870f4 上复现，与本项目改动无关；
#     按「上游文件只允许追加式改动」的铁律，我们不改上游测试，改为在环境下规避。
RUST_MIN_STACK=33554432 cargo test -p dbx-web --bin dbx-web

# 3) 接缝自检（见 4.3）
grep -n "self\.db" crates/dbx-core/src/persistence/storage.rs | grep -vE "^[0-9]+: *//" | wc -l   # 期望 2（仅代码引用）

# 4) 前端测试（认证模式探测 + 端点分流）
pnpm install --frozen-lockfile       # 首次或依赖变更时
pnpm vitest run apps/desktop/src/lib/__tests__/auth/authMode.spec.ts \
               apps/desktop/src/lib/__tests__/startup/ \
               apps/desktop/src/components/auth/__tests__/LoginPage.spec.ts

# 5) 前端类型检查
#    vue-tsc 在全量类型推导时峰值内存 >4GB，Node 默认堆会 OOM。
#    注意：OOM 表现为 node 崩溃堆栈（"JavaScript heap out of memory"），
#    不是 TS 报错——别把它误当成类型错误去排查。
NODE_OPTIONS=--max-old-space-size=8192 pnpm typecheck

# 6) 端到端冒烟（见 docs/secondary-dev/03-验收清单.md）
```

### 冒烟要点

| 验证项 | 期望 |
| --- | --- |
| 多用户未启用时 `GET /auth/check` | 返回上游字段 + `mode: "single"`，语义与上游一致 |
| 多用户启用、无用户时 `GET /auth/check` | `setup_required: true`，`mode: "multi"` |
| 首次启动（多用户） | 前端进入多用户模式，显示用户名 + 密码 |
| 建首个管理员 | `POST /auth/multi/setup` 返回 `201` |
| 再次 setup | 返回 `409 already_initialized`（不可匿名建号） |
| 建第二个用户 | 管理员 `POST /auth/multi/users` 返回 `201` |
| 用户 A 建连接 → 用户 B 登录 | B **看不到** A 的连接（数据隔离） |
| 用户 A 建连接 → A 重新登录 | A **仍能看到**自己的连接（持久化） |
| 审计开启后执行写操作 | `<audit_dir>/audit-YYYY-MM-DD.jsonl` 出现对应行；`outcome` 按码映射（2xx→`ok`，401/403→`denied`，其余→`error`） |
| 登录失败（未认证） | 也写入一条，`user_id:"attempt:<用户名>"`、`outcome:"denied"` |
| 审计未开启 | 无审计文件产生，业务请求耗时不受影响 |

---

## 9. 禁止事项

1. **禁止向上游仓库推送任何内容**（含分支、tag、PR、issue）。
2. **禁止用 `git push --force` 推 `main` 分支**。
3. **禁止在审计事件里写入请求体、密码、密钥、SQL 字面量**。
   审计只记：方法、路径、状态码、耗时、来源 IP、身份。
4. **禁止信任 `X-Forwarded-For` / `X-Real-IP` 做访问控制**。
   这两个头可被伪造，仅用于审计留痕。
5. **禁止把 `<user_id>` 未校验即拼进路径**。
6. **禁止在 `dbx-auth` / `dbx-audit` 里引入 workspace 内依赖**
   （会破坏零依赖叶子节点的设计，导致上游同步时产生环形风险）。

---

## 10. 安全红线

| 项 | 要求 |
| --- | --- |
| 密码存储 | Argon2id（`argon2` crate，与上游 `auth.rs` 同族） |
| 密码强度 | ≥8 位、非弱口令黑名单、≥2 类字符（`PasswordHasher::check_strength`） |
| 会话令牌 | 进程内随机 token，cookie `HttpOnly` + `SameSite=Lax`；TLS 部署加 `Secure` |
| 用户名枚举 | 登录失败**合并**返回「用户不存在」与「密码错误」 |
| 密码哈希泄露 | `User` 的 `password_hash` 带 `#[serde(skip_serializing)]` |
| 越权删除 | 管理员**不可**删除或禁用自己（`cannot_delete_self` / `cannot_disable_self`） |
| 改密后 | 撤销该用户其它会话（保留当前端） |
| 重置密码/禁用后 | 强制该用户全部下线 |
| 审计可用性 | `record()` 永不阻塞——channel 满则丢弃并计数，绝不拖垮业务请求 |
