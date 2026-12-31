# 验真关（VerityGate）Linux Docker 离线包

适用于 **x86_64 / amd64 Linux**；需要 Docker Engine、Docker Compose 2.24+，以及支持 Chromium 嵌套用户命名空间的宿主机。此包不包含 Docker 本身。以下命令在解压后的目录中执行，无须从镜像仓库拉取应用或安装 Node.js / Python：

```sh
sha256sum -c CONTENTS.sha256
docker load -i image.tar
docker compose -p veritygate up -d --wait
docker compose -p veritygate ps
```

在本机打开 <http://127.0.0.1:7860>，运行内置标准样例、再运行缺陷样例；默认 Mock，不需要 API Key。仅为本机使用，保持回环端口绑定、非 root 用户和随包的 Chromium 沙箱配置。不能正常启用沙箱时请更换兼容的运行环境，不要关闭沙箱。

```sh
# 停止并保留数据
docker compose -p veritygate down
```

更新前停机并备份数据；重启或升级使用原来的 Compose 项目名以保留数据卷。已有部署若未使用 `veritygate`，请用原项目名代替。不要使用 `down -v`，它会删除数据卷。若主机为无桌面的 Linux，可从自己的电脑使用 SSH 端口转发连接，不要将工作台直接暴露到公网。
