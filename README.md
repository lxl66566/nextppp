# nextppp

Rust 写的代理隧道，bypass GFW。协议魔改自 [openppp2](https://github.com/liulilittle/openppp2)。

- 性能详见[端到端吞吐量](#端到端吞吐量)。

## 安装

以下任选其一：

- 从 [Releases](https://github.com/lxl66566/nextppp/releases) 下载 prebuilt binary。
- 使用 [bpm](https://github.com/lxl66566/bpm-rs) 安装：`bpm i https://github.com/lxl66566/nextppp`
- NixOS 用户：从我的 [NUR](https://github.com/lxl66566/NUR) 安装 + 使用 module 配置

## 快速开始

```sh
# 服务端：生成示例配置并编辑（务必修改 password）
nextppp server --init
nextppp server -c nextppp-server.jsonc

# 客户端：生成示例配置并编辑（server 地址 + 与服务器一致的 password）
nextppp client --init
nextppp client -c nextppp-client.jsonc
```

客户端默认监听 `127.0.0.1:1080`。直接把系统代理指向该 SOCKS5 地址即可；
更常见的用法是作为 sing-box 的 outbound，由 sing-box 负责分流：

```jsonc
// sing-box 配置示意：apps -> sing-box (规则/geosite/geoip) -> nextppp-client -> 隧道
{
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 2080 }],
  "outbounds": [
    { "type": "socks", "tag": "nextppp", "server": "127.0.0.1", "server_port": 1080 },
    { "type": "direct", "tag": "direct" },
  ],
  "route": {
    "rules": [{ "domain_suffix": [".cn"], "outbound": "direct" }],
    "final": "nextppp",
  },
}
```

## 配置

`--init` 生成的示例配置已带注释，按注释修改即可。要点：

- 顶层 `password` 是共享隧道口令，同时充当两层 cipher 的密钥；
  需要分层密钥时才在 `obfuscation` 里覆写 `protocol_key` / `transport_key`
  （共用一个口令是安全的，核心 KDF 对两层做了域分离，见协议文档 §5.2.1）。
- 两端 `obfuscation` 段必须一致（含密码）；除密码外所有字段参与握手校验，不一致会显式报错。
- `obfuscation` 中的 `masked` / `delta_encode` / `shuffle_data` 是旧版 openppp2 的负载变换，数据面默认关闭（握手前仍强制开启）：`transport` 密文已是均匀随机流，打开只增加单核 CPU 开销。
- `password` 部署时必须修改（仍为内置占位符时启动会告警）。
- 配置文件为 jsonc，支持注释与尾逗号。

## 多链路聚合（bond）

服务端无需额外配置：`listen` 单端口同时服务两种会话角色（普通隧道与 bond
链路），由客户端在握手中声明；`bond_enabled: false` 可拒绝链路角色（默认
接受，链路与普通隧道一样是认证会话）。客户端配置可选的 `bond` 入站后，得到
**两个本地 SOCKS5 入站**：

- `listen`（延迟路径）：普通单连接隧道。聚合会引入跨链路的调度与重组开销，
  交互流量（网页、游戏、ssh）留在这一路最优。
- `bond.listen`（带宽路径）：每条隧道由 `links` 条 nextppp 链路聚合而成
  （[aggligator](https://github.com/remoc-rs/aggligator)，运行在 nextppp 加密流内部）。
  单流 TCP 受丢包/RTT 限制时，多链路条带化可成倍提升吞吐，且单条链路断开
  时未确认数据自动经其余链路重发，隧道不中断。

链路本身就是普通的 nextppp 会话（与普通隧道拨同一个服务端口），线上流量
与普通隧道无法区分，聚合协议全部运行在链路加密之内，不引入新的 DPI 特征。

在 sing-box 里配置两个 socks outbound（分别指向两个入站），按规则把大带宽
流量（下载、测速、视频）路由到 bond 入站，其余走默认入站即可。

## 其他

- 日志级别通过 `SPDLOG_RS_LEVEL` 环境变量控制（`debug` / `trace` / `off`），默认 `info`。

## 测试与基准

### 端到端吞吐量

集成测试 `crates/client/tests/throughput.rs` 走完整链路（socks5 入站 -> client ->
mux 隧道 -> server -> 本地 echo），测单向字节速率。AMD 7945HX 上 server 与 client
均限单核、默认配置（binary 帧 + aes-256-ctr + 数据面负载变换关闭）下 6 轮 256 MiB 传输：

```sh
cargo test -p nextppp-client --release --test throughput -- --ignored --nocapture
# throughput: 268435456 bytes (256 MiB) in 0.52-0.55s = 464.90-496.67 MiB/s
# （中位数 ≈484.9 MiB/s，server cpu 0, client cpu 1）
```

同一主机打开旧版负载变换（`masked` + `delta_encode` + `shuffle_data`，5 轮 128 MiB）时中位数约 221 MiB/s，
关闭后吞吐提升约 2.2 倍。

## 文档

- 协议规范：[crates/core/README.md](crates/core/README.md)
- 原版 openppp2 算法复现规范：[docs/openppp2-algo.md](docs/openppp2-algo.md)
