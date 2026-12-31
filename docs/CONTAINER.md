# Linux Docker 部署：验真关（VerityGate）

使用 Docker Engine 的 Linux 容器和 Docker Compose **2.24+**（可选 `.env` 需要此版本）。运行环境需支持在非管理员进程中创建 Chromium 沙箱所需的嵌套用户命名空间。Compose 是受支持的容器入口；裸 `docker run` 没有这里的运行设置。

## 从 v1.1.1 源码构建

在 [v1.1.1 发布页](https://github.com/damaomao8fox/VerityGate/releases/tag/v1.1.1) 下载源码 ZIP，解压并切换至包含 `Dockerfile` 和 `compose.yaml` 的目录。宿主机不必单独安装 Python、Node.js 或 Chromium；首次构建需要联网获取基础镜像和依赖。

```sh
docker compose -p veritygate up --build --wait
docker compose -p veritygate ps
```

打开 [http://127.0.0.1:7860](http://127.0.0.1:7860)，先运行「标准样例」，再运行「缺陷样例」，打开报告检查结果与截图。若未就绪，可用 `docker compose -p veritygate logs --tail=100 veritygate` 查看日志。

正常停用：

```sh
docker compose -p veritygate down
```

上面的项目名 `veritygate` 适合新部署。如已有旧版，请先备份，始终把 `-p veritygate` 换成原项目名，避免接入一份空数据卷。

绑定地址固定为宿主机回环地址，不是公网部署。端口占用时，给 Compose 设置 `VERITYGATE_HOST_PORT`（默认 `7860`）。容器始终用镜像内的 Chromium 和 `/app/var/veritygate` 数据目录；宿主机的 Chromium 或数据路径配置不适用于容器。未设置 `.env` 仍可用 Mock 跑真实浏览器验收。Live 的密钥只应通过后端环境设置，不进镜像、前端或源码。不要公开包含密钥的 Compose 展开配置。

`docker compose down` 保留 `veritygate-data` 命名卷，含 SQLite、离线项目和验收证据。用**同一个 Compose 项目名**重启可继续使用原数据；换文件夹或版本时，可用 `docker compose -p <原项目名> …` 固定项目名。不要为了更新或停机使用 `down -v`，它会删除命名卷。

## 可选：加载已构建的 Linux amd64 镜像

仅当 [v1.1.1 发布页](https://github.com/damaomao8fox/VerityGate/releases/tag/v1.1.1) 的 Assets 列出 `VerityGate-1.1.1-Linux-amd64-Docker.tar.gz` 时使用此方式；否则用上面的源码构建。该包适用于 x86_64 Linux，不能作为原生 ARM64 镜像使用。下载后核对发布页给出的 SHA-256，再在本机执行：

```sh
tar -xzf VerityGate-1.1.1-Linux-amd64-Docker.tar.gz
cd VerityGate-1.1.1-Linux-amd64-Docker
docker load -i image.tar
docker compose -p veritygate up -d --wait
```

请保留包内的 `compose.yaml` 和 `docker/chromium-seccomp.json`；离线运行需要的不只是镜像。访问、停止和保留数据的方法与上文相同。

## Docker 发布验收

在干净的 Linux Docker runner、空闲的 7860 端口做真实验收（仅 QA 自编页面和 Mock，不需 API Key）：

```sh
python -m qa.platform_smoke --mode docker --out docker-verified.json --log-dir docker-logs
```

应从工作台入口获得构建后的 HTML 与 JS，执行内置正负样例及离线导入项目，在同一命名卷上重建容器并复核历史报告和截图。健康检查只证明 API 和已构建工作台可用，**不是** Chromium 或任一项目的通过证明。

## Chromium 沙箱

容器以 UID/GID `10001` 启动，只跑一个服务进程；Compose 移除默认 capabilities，禁止提权，使用独立共享内存和 init。离线导入仍要求 Chromium 沙箱，不能开启沙箱的宿主机将得到 `BLOCKED`，而不是跳过沙箱或算作通过。遇到此结果请换到支持嵌套用户命名空间且保留其安全策略的 Linux Docker 环境。

- [`docker/chromium-seccomp.json`](../docker/chromium-seccomp.json) 的基础是 [Moby seccomp/v0.3.0 默认配置](https://github.com/moby/profiles/blob/4b8214fc4971e06172938a1f1554ccff6647ee80/seccomp/default.json)，按 [Playwright Docker 指南](https://playwright.dev/python/docs/docker) 增加 `clone`、`setns`、`unshare` 三项命名空间调用，保持默认拒绝。同时去掉旧 `socketcall` 条目，保留 Moby 对 `socket` 参数的限制，未增加 `io_uring` 权限。容器验收确认 Chromium 的 namespace sandbox 需要在自己的子用户命名空间执行 `chroot`：放行该系统调用，但不向容器进程添加 capability；内核仍核验调用者在其命名空间内的权限。
- Moby 原始配置的 SHA-256：`6416b47770785a41ac59073cdc77d9fe98517df2799dc83ef207e622de3053f6`。按上游 [Apache-2.0](../docker/LICENSE-MOBY-APACHE-2.0) 分发；规则参考 [Playwright v1.66.1](https://github.com/microsoft/playwright/blob/v1.66.1/utils/docker/seccomp_profile.json)。
