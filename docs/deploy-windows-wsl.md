# 在 Windows + WSL2 上部署

这份文档来自一次真实部署（Win10 + WSL2 Ubuntu 22.04，非 Docker Desktop），
记录**只有在这种环境下才会出现**的问题。原生 Linux / macOS 不需要看。

前提：WSL 里已装 Docker 引擎（不是 Docker Desktop 的 Linux 容器模式）。

---

## 三条命令

```bash
wsl -d Ubuntu-22.04 -e bash -c "cd ~/rs && bash scripts/preflight.sh"
wsl -d Ubuntu-22.04 -e bash -c "cd ~/rs && make install"
```

`preflight` 会把下面大部分坑直接指出来。如果它说「可以部署」，再往下走。

---

## 会踩的七个坑

### 0. 架构不对，传什么都白费（最根本）

Mac（arm64）和 Win10（x86_64）**镜像架构不同**。用 `docker save` 从 Mac 导出、
传到 Windows 加载，只会得到两种结果：

- `docker load` 报 `content digest ... not found`
- 或者侥幸加载成功，但 `docker run` 报 `exec format error`

**成因**：多架构镜像的 `index.json` 里列着 amd64 / arm64 / attestation 三份
manifest，但 `docker save` **只导出本机架构的镜像层**，索引里却仍保留全部条目。
加载方按索引去找 amd64 的层，找不到就报错。

**结论：架构不同的机器之间不要传镜像。** 让目标机器自己拉：

```bash
docker pull --platform linux/amd64 docker.1ms.run/projectdiscovery/nuclei:v3.3.8
docker tag  docker.1ms.run/projectdiscovery/nuclei:v3.3.8 projectdiscovery/nuclei:v3.3.8
```

`docker save` 只在**同架构**机器之间可靠（例如两台 x86 服务器互传）。

**怎么快速判断镜像架构对不对**：看大小。

```bash
docker images --format "{{.Repository}}:{{.Tag}} {{.Size}}" | grep nuclei
# 544MB   ← arm64 残缺副本（Mac 上 dockersave 传过来的），x86 上起不来
# 1.33GB  ← amd64 完整版，正确
```

标签存在 ≠ 镜像能用。`docker pull` 会说 "Image is up to date" 因为标签在，
但 `docker run` 时才会报 `apply layer error`。**看到明显偏小就是坏的**：

```bash
docker rmi -f projectdiscovery/nuclei:v3.3.8
docker pull --platform linux/amd64 projectdiscovery/nuclei:v3.3.8
docker run --rm --platform linux/amd64 --entrypoint nuclei projectdiscovery/nuclei:v3.3.8 -version
```

最后一次验证那行 `Nuclei Engine Version: v3.3.8` 必须能打出来 —— 打不出来就是镜像坏的。

---

### 1. 镜像名对不上（`No such image: rs-xxx`）

compose 用**目录名前缀**给镜像命名。目录叫 `rs` 时，期望的是 `rs-backend:latest`，
但 compose build 出来的是 `rs-backend:latest` —— 如果你从别处拷来的是
`redscope-backend:latest`，就会报 `No such image`。

```bash
# 用 `--no-build` 复用它机镜像时，先补 tag
for s in backend celery_worker frontend scan-runner; do
  docker tag redscope-$s:latest rs-$s:latest
done
```

### 2. scan-runner 连不上 Docker（`{"status":"degraded","docker":"error"}`）

`docker.sock` 属于 `root:docker`，权限 660。容器里的 `scanner` 用户（uid 999）
必须**在 docker 组里**才能访问。compose 靠 `group_add` 加这个组。

**WSL 的 docker 组 GID 不一定是 0**（我这台是 1001），而 `group_add` 默认写的可能是 `"0"`：

```bash
getent group docker   # 看真实 GID
# 然后改 docker-compose.yml：
#   group_add:
#     - "1001"     ← 换成上面查到的 GID
docker compose up -d --no-build --force-recreate --no-deps scan-runner
```

**症状很隐蔽**：`/health` 仍然返回 200（服务在跑），只有实际扫描时才会失败。

### 3. 密码文件被覆盖（登录 401）

如果把别处的 `data/` 目录一起拷过来，`data/init-password` 是**旧机器**生成的，
和 WSL 里数据库的实际密码不一致。

```bash
# 按文件里的密码重置数据库
HASH=$(docker exec rs-backend-1 python -c "import bcrypt,sys; print(bcrypt.hashpw(sys.argv[1].encode(), bcrypt.gensalt(12)).decode())" '你的密码')
docker exec rs-db-1 psql -U redscope -d redscope -c "UPDATE users SET password_hash='$HASH' WHERE username='admin';"
```

### 4. 模板 volume 是空的（扫描"完成"但 0 漏洞）

这是最危险的一个。nuclei 模板 volume 为空时，它会用**空模板集**跑完，
退出码 0、结果 0 条 —— 上层看到「扫描完成、无漏洞」。

**两个原因叠加**：

**a) compose 会给 volume 名加项目前缀。** 目录叫 `rs` 时，compose 里写
`rs_nuclei_templates`，实际创建的 volume 名是 **`rs_rs_nuclei_templates`**（双前缀）。
手动往 `rs_nuclei_templates` 导模板，等于导到了另一个空卷。

```bash
docker volume ls | grep nuclei        # 看清真实名字，通常是 rs_rs_*
```

**b) 顶层 `volumes:` 必须声明这个卷**，否则 compose 报
`service "scan-runner" refers to undefined volume`：

```yaml
volumes:
  rs_nuclei_templates:      # ← 顶层声明
    ...
```

**导入模板**（从已有环境拷）：

```bash
# 导出（源机器）
docker run --rm -v <源volume>:/t alpine tar czf - -C /t . > templates.tar.gz

# 导入（目标机器）—— 必须 --user root，否则 tar 解压时 Permission denied
docker run --rm --user root -v rs_rs_nuclei_templates:/t -v /mnt/c/Users/<你>:/src \
  --entrypoint sh <任意本地镜像> -c "cd /t && tar xzf /src/templates.tar.gz && chmod -R a+rX /t"
```

### 5. `/root` 不可读（`Permission denied`）

模板挂在 `/root/nuclei-templates`，但 `/root` 是 `700`，`scanner`（999）进不去。

```bash
docker exec -u root rs-scan-runner-1 sh -c "chmod o+x /root"
```

**注意**：这是临时的，容器重建就丢。根治办法是把模板挂到 `/templates` 之类的
非 `$HOME` 路径，并同步改 scan-runner 里的路径常量。

### 6. 引擎镜像没拉（`ImageNotFound`）→ 静默返回 0 结果

`docker load` 大镜像（如 nuclei 279MB）在 WSL 上可能**部分损坏**：

```
Error unpacking image: apply layer error ... content digest not found
```

但 `docker images` 里**仍然能看到这个 tag**，`docker run` 才会失败。

**这类失败如果我们没修，会变成假阴性**（已修）：扫描容器起不来时，
旧代码只打一行日志就继续，最终报告「0 漏洞」。现在会直接让 job 失败。

**拉镜像走代理或镜像源**：

```bash
# 方式一：daemon 级代理（原生 Docker 唯一有效的方式）
# 注意 ~/.docker/config.json 里的 "proxies" 只影响 docker build，
# 对 docker pull 无效 —— pull 由 daemon 执行，必须改 daemon 配置。
WINIP=$(ip route | grep default | awk '{print $3}')   # WSL 里不是 127.0.0.1
sudo mkdir -p /etc/systemd/system/docker.service.d
sudo tee /etc/systemd/system/docker.service.d/http-proxy.conf <<EOF
[Service]
Environment="HTTP_PROXY=http://$WINIP:7890"
Environment="HTTPS_PROXY=http://$WINIP:7890"
Environment="NO_PROXY=localhost,127.0.0.1"
EOF
sudo systemctl daemon-reload && sudo systemctl restart docker
# 之后直接拉官方源，速度取决于代理
docker pull --platform linux/amd64 projectdiscovery/nuclei:v3.3.8

# 方式二：镜像源（无需 sudo，但国内镜像站对大镜像常限速）
docker pull docker.1ms.run/projectdiscovery/nuclei:v3.3.8
docker tag  docker.1ms.run/projectdiscovery/nuclei:v3.3.8 projectdiscovery/nuclei:v3.3.8
```

**OrbStack / Docker Desktop 例外**：它们的 `~/.orbstack/config/docker.json`（或
Docker Desktop 设置）里的 `proxies` 字段**对 pull 有效**，因为 pull 由桌面端的
虚拟机执行。所以 Mac 上配这个就能用，Linux 原生 Docker 不行。

**WSL2 里代理地址不是 127.0.0.1**：WSL 是独立 VM，要用 Windows 的网关 IP：

```bash
ip route | grep default | awk '{print $3}'    # 通常是 172.x.x.1
```

---

## 验证部署成功

不要只看 `/health` —— 它会骗人。跑一次真实扫描：

```bash
# 1. scan-runner 必须 docker:connected
curl -s http://127.0.0.1:9090/health
# {"status":"ok","docker":"connected"}

# 2. 容器里能看到模板
docker exec rs-scan-runner-1 sh -c "ls /root/nuclei-templates | head -3"

# 3. 真扫一个已知有洞的目标，必须出结果
#    只需要一次：扫不出来就说明链路是断的
```

**判断标准**：扫描一个你**确定有漏洞**的目标。如果结果 0 条，是链路问题，不是目标干净。

---

## 坑 8：卷名写死 —— 资产 0 条，但漏洞能出

**症状**：扫描 `completed`，漏洞列表有内容，但**资产列表 0 条**。

**根因**：`scan-runner/main.py` 里卷名写死：

```python
SCAN_OUTPUT_VOLUME = os.environ.get("SCAN_OUTPUT_VOLUME", "redscope_scan_output")
```

compose 项目名是 `rs` 时，实际卷名是 `rs_scan_output`。子容器于是挂了一个
**同名但空**的卷，找不到 `targets.txt`：

```
[FTL] No input provided: no files found    (exit 1)
```

**为什么 nuclei 没事**：它用 `-u http://...` 直接给目标，不读文件。
`httpx` / `dirsearch` 用 `-l targets.txt` 读文件，全军覆没。

**表现为**：「3 条漏洞全是 nuclei 打的」，其他引擎一条都没出。

**修法**：卷名不写死，从自己的挂载里反查：

```python
def _detect_volume(dest, env_key, fallback):
    me = docker_client.containers.get(socket.gethostname())
    for m in me.attrs["Mounts"]:
        if m.get("Destination") == dest:
            return m["Name"]
```

**验证**：扫描后看资产数应该 ≥ 目标数。

```bash
curl -s ".../projects/N/assets" -H "Authorization: Bearer $TOK" \
  | python3 -c "import sys,json; print(len(json.load(sys.stdin).get('items') or []))"
```

**判断口诀**：漏洞有、资产无 → 先查卷挂载，别查目标。

---

## 坑 9：group_add 重建后丢失

**症状**：`{"status":"degraded","docker":"error","detail":"PermissionError(13, 'Permission denied')"}`

**根因**：`docker compose up --force-recreate` 重新读 `docker-compose.yml`。
如果那里写的是 `group_add: "0"` 而 `docker.sock` 的 GID 是 1001，
容器组里就没有 1001。

**修法**：

```bash
stat -c '%g' /var/run/docker.sock      # 查真实 GID
# 把 docker-compose.yml 的 group_add 改成那个数字
```

**验证**：

```bash
docker exec rs-scan-runner-1 id
# 必须包含 uid=999(scanner) 和 docker.sock 的 GID
```
