# 启动、升级与恢复

升级前停止服务并备份整个 VERITYGATE_DATA_DIR；v2 新增 upgrade.sqlite3、v2_projects/、v2-evidence/，原 runs.sqlite3、projects/ 和 evidence/ 不改。回退旧源码时不会显示 v2 记录；不要删除这些文件。完整恢复步骤见 [多文件工作区指南](upgrade/USER.md#本地数据与恢复)。容器如未包含 Node 和前端可信 TypeScript 解析器，源码索引会明确标记 JS/TS 解析覆盖缺失，不能声称完整支持。

验真关（VerityGate）是本机单用户工作台。GitHub Release 提供版本化源码和 Windows x64 安装包，不会创建公网网站。它没有公网所需的登录、用户隔离和用量限制，不要将工作台直接对外开放。

## 启动和停止

| 环境 | 启动 | 停止 |
| --- | --- | --- |
| Windows x64 安装包 | 在 [v1.1.1 发布页](https://github.com/damaomao8fox/VerityGate/releases/tag/v1.1.1) 下载并运行 `VerityGate-1.1.1-Setup-x64.exe`，然后打开桌面快捷方式。 | 关闭启动窗口。升级前先停止并备份数据，卸载旧程序时在清理数据提示中选择「否」。 |
| Windows（源码） | 安装 Python 3.12 与 Node.js 22.12+（含 npm），解压后双击 `Start-VerityGate.cmd`。也可在 PowerShell 中运行 `.\Start-VerityGate.cmd` 查看启动输出。 | 保持启动终端运行。按 Ctrl+C，等进程完全退出。 |
| Linux / macOS | 在源码目录运行 `bash ./start.sh`，使用 Python 3.12 与 Node.js 22.12+（含 npm）。Linux 若提示浏览器缺少系统库，见 [Playwright 系统依赖说明](https://playwright.dev/python/docs/browsers#install-system-dependencies)。 | 按 Ctrl+C，等进程完全退出。 |
| Linux Docker Compose | 在发布源码目录运行 `docker compose -p veritygate up --build --wait`；已有部署使用原项目名。前提和检查命令见 [容器说明](CONTAINER.md)。 | 用 `docker compose -p veritygate down`（项目名与启动时相同）。**不要加 `-v`**，否则会删除用于保存数据的命名卷。 |

打开 [http://127.0.0.1:7860](http://127.0.0.1:7860)。第一次从源码启动时会安装依赖；Docker 第一次会构建镜像。开发依赖、浏览器和前端资源准备完成，不等于业务已经验收。先在默认 Mock 模式跑「健康样例」，确认运行结束、报告能打开并看到截图。支持入口与实际验证范围不同，请查对应版本的 QA 记录。

从源码启动时，两种脚本均支持 `--setup-only`（准备环境后退出）、`--rebuild`（刷新 Python 和前端依赖/构建）、`--port 端口号`（只改本机端口）。也可用 `VERITYGATE_PORT` 设置端口，进程环境里的值优先于 `.env`。例如 Windows 下运行 `.\Start-VerityGate.cmd --port 7861` 后，需打开 `http://127.0.0.1:7861`。换端口不会解除数据目录锁。Python 不在默认路径时可将 `VERITYGATE_PYTHON` 设为 Python 3.12 的可执行文件绝对路径。Windows 自动化场景可设 `VERITYGATE_NO_PAUSE=1`，让失败时直接返回。

## 从指定提交重建 Windows x64 安装包

以下步骤面向需要重新打包的开发者。普通试用者直接下载安装包即可。安装包内含 Python 运行时及 Playwright 驱动，但不含浏览器；运行浏览器验收需系统已有受支持的 Microsoft Edge，或可用的 Chromium。使用 Windows x64、Git、Python 3.10+、Node.js 22.12+（含 npm）、NSIS 3 和 64 位 .NET Framework 4.x C# 编译器。把 `makensis.exe` 加入 PATH，或把下面的 `$nsis` 改为它的绝对路径。

1. 用 Git 克隆公开仓库，并确保本地已有 `v1.1.1` 标签。不要直接使用没有 Git 历史的源码 ZIP：构建脚本会从指定提交执行 `git archive`；未提交的修改不会被打进安装包。
2. 下载[官方 v1.1.0 x64 安装包](https://github.com/damaomao8fox/VerityGate/releases/download/v1.1.0/VerityGate-1.1.0-Setup-x64.exe)作为**只读运行时依赖**，无需运行旧安装程序。脚本校验它的 SHA-256（`5df1468ad25676050026baab967a6a4d64925b4bac7c931c90535b73322c8ec8`）及 Python 依赖锁；只复用已锁定的第三方运行时，应用后端来自指定提交，前端、启动器和安装程序重新构建。
3. 从仓库根目录执行 PowerShell 命令；按实际路径设置 `$base`，`$out` 必须是仓库外**尚不存在**的目录：

```powershell
$base = Join-Path "$HOME\Downloads" "VerityGate-1.1.0-Setup-x64.exe"
$nsis = (Get-Command makensis.exe -ErrorAction Stop).Source
$out = Join-Path (Split-Path -Parent $PWD.Path) "VerityGate-1.1.1-build"
py -3 .\packaging\windows\build_release.py --ref v1.1.1 --runtime-installer "$base" --makensis "$nsis" --output "$out"
```

首次构建会运行 `npm ci`；已有完整 npm 缓存时可加 `--npm-offline`。产物包括 `VerityGate-1.1.1-Setup-x64.exe` 和 `windows-build.json`（源码提交、产物 SHA-256 及大小）。不应把整个构建目录当作发布包上传。

## 让升级后的新目录继续看到历史

直接启动时默认使用源码目录下的 `var/veritygate`。解压新版本到另一个目录会有另一个默认数据目录。希望多个版本先后使用同一份历史时，请准备一个独立、可写的本地目录，在启动前设置 **绝对路径**。同一时刻只允许运行一个持有该目录的 VerityGate 进程。

例如在 PowerShell 中：

```powershell
$env:VERITYGATE_DATA_DIR = Join-Path $env:LOCALAPPDATA "VerityGate\data"
.\Start-VerityGate.cmd
```

在 Bash 中：

```bash
export VERITYGATE_DATA_DIR="$HOME/veritygate-data"
bash ./start.sh
```

这两种环境变量命令仅影响当前终端及其子进程；以后从另一个终端启动时，要重新设置同一路径，或者将本机数据路径写入被 Git 忽略的 `.env`。如果旧版已有历史，应在停掉旧服务后，把旧数据目录的**全部内容**复制到新的空目录，再让新版指向它。只复制 SQLite 文件会漏掉项目和证据附件。不要把数据目录设在跨机器共享或同步的文件夹。

Compose 默认把数据写入 `veritygate-data` 命名卷；保持相同的 Compose 项目名可使用原来的卷。若换了目录或项目名，先核对新实例是否仍使用原卷。容器内路径和直接启动时的宿主机文件夹是两种配置，不会自动互相迁移。

## 备份并验证恢复

### 直接启动的文件目录

1. 停止旧服务，确认不在处理运行，再复制整个数据目录到新的备份目录。留一个旧版本未改动的备份。整个目录含 SQLite、验收证据及项目快照；不要只复制报告或数据库。
2. 升级后用同一数据目录启动新版，并打开一条旧报告核对。运行一次 Mock，确认新运行正常。
3. 验证恢复时，停止服务，把备份复制到**另一个空的本地目录**，将 `VERITYGATE_DATA_DIR` 指向该目录后启动。打开旧记录、截图和历史项目版本，再跑一个用例。不满意可停掉恢复实例，回到原数据目录；不要把旧数据直接覆盖到正在运行的实例。

### Compose 命名卷

用 Bash 运行以下命令，从已停止的服务卷导出归档。先选一个不会覆盖既有备份的文件名。不要把包含本地验收内容的归档上传到公共仓库。

```bash
docker compose stop veritygate
docker compose run --rm --no-deps -T --entrypoint tar veritygate \
  -C /app/var/veritygate -czf - . > veritygate-data-backup.tgz
tar -tzf veritygate-data-backup.tgz
```

用一个**从未使用过的** Compose 项目名建立空卷，验证从刚保存、由自己掌控的备份中恢复。示例中的 `veritygate-restored` 请换成该空项目名；确认原服务已停止且没有占用 7860 端口：

```bash
docker compose -p veritygate-restored build veritygate
docker compose -p veritygate-restored run --rm --no-deps -T --entrypoint tar veritygate \
  --no-same-owner -C /app/var/veritygate -xzf - < veritygate-data-backup.tgz
docker compose -p veritygate-restored up --wait
```

打开旧报告和截图，并用默认 Mock 跑一次样例。完成后停掉恢复实例，再启动原实例。不要用 `down -v` 当作普通停止命令。[Docker 命名卷与备份说明](https://docs.docker.com/engine/storage/volumes/)。

## 可选：让内置样例使用真实模型

不配置 API 也能运行真实浏览器验收。需要 Live 时，把 `VERITYGATE_LIVE_ENABLED`、`VERITYGATE_API_BASE_URL`、`VERITYGATE_MODEL`、`VERITYGATE_API_KEY` 设置为仅后端可读的环境变量，或者在本机从 `.env.example` 复制出被 Git 忽略的 `.env` 再填写。不要把密钥放进浏览器、源码、镜像、报告或备份包。Docker Compose 修改 `.env` 后用 `docker compose up --force-recreate --wait` 重建容器配置，而不是只重启旧容器。

内置样例运行时再选择 Live。导入的 HTML 不调用模型。健康页的 `live_configured` 只表明本地配置可解析，不代表服务商鉴权、网络和 JSON 输出都能通过。临时测试完应停止或关闭 Live，并在服务商控制台撤销临时密钥。[完整模型配置](MODELS.md)。

## 先检查什么

| 现象 | 怎么处理 |
| --- | --- |
| 提示数据目录正在使用 | 停止原来的 VerityGate 进程，或明确选择不同的数据目录。锁由操作系统在进程退出时释放；不要手动删除 `.veritygate.lock` 文件。 |
| 7860 端口已占用 | 检查是不是另一个本机 VerityGate 或 Compose 实例仍在运行。停掉冲突实例后重新启动，或原生启动时用 `--port` 选另一个本机端口；不要改成对外监听。 |
| 打开应用却看不到原历史 | 检查实际使用的是哪个本机数据目录或 Compose 项目下的命名卷；先定位旧数据，再升级或恢复。 |
| 验收显示 `BLOCKED` 或 `UNVERIFIED` | 查看运行事件，区分浏览器不可用、证据缺失与模型接入失败。容器不满足浏览器沙箱条件时，不要改成无沙箱运行。 |
| Live 不可用、Mock 正常 | 查看后端配置、服务商网络/权限及运行事件。能正常调用模型仍不代表浏览器用例通过。 |
