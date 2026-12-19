# 轻量版 V2 验证报告

2026-12-19，Linux，FlClash **0.9.6+2026121510** 自带的 FlClashCore（Concord 0.1.0）。通用模块与固定版本的 B 站模块同时启用时，域名拒绝、B 站响应处理、证书范围和独立停用均符合预期。另有一个涉及显式端口的原 B 站模块限制，见下表。

验证使用独立进程、临时配置和回环端口。HTTP、CONNECT、TLS 和 HTTP/2 目标均为受控模拟站，不向真实广告、登录、支付或视频服务提交测试请求。没有改动系统信任库或日常使用的 FlClash。结果反映该内核在这些输入下的行为；尚未做 Android 真机使用、耗电或长时间运行测试。

## 1. 开启 HTTPS 解密，同时使用两个模块

[SGModule 与 B 站联测](../reports/dual_module_test.json) · [YAML 与 B 站联测](../reports/dual_module_yaml.json) · [测试程序](../tools/dual_module_test.py) · [HTTP/2 模拟站](../tools/bili_fixture.mjs)

- 使用实际模块文件和相对路径 `modules/…`。测试前校验 [B 站模块](https://github.com/PhonetoFR/flclash-mitm-adblock/blob/d2ea97189145f3207fae5ef3faa340192c9bbfcc/modules/FlClash-Bili-AdBlock.stoverride)及其[固定脚本](https://github.com/PhonetoFR/flclash-mitm-adblock/blob/9f8e1e1a9ad11f1b7571418bfb95db9699f8288a/scripts/bili-video-ads.js)的 SHA-256，预置到测试内核的资源缓存。检查 `inForce`、拒收项、实际路由表、脚本 URL、文件名及资源状态 `ok`。通用模块解析为 4,452 条规则，无脚本、远程资源、解密主机或忽略项。
- HTTP/2 测试使用两条独立信任链，客户端按主机名仅信任预期的证书。临时内核的上游 HTTP 代理只能连接本进程的回环模拟站。为接入该自签源站，测试进程在这一步跳过内核对上游的证书校验；客户端仍校验证书和主机名。发布的模块和配置均未添加跳过校验的设置。
- 测试中 B 站模块声明的 5 个解密主机是 `grpc.biliapi.net`、`app.bilibili.com`、`api.bilibili.com`、`api.live.bilibili.com`、`line3-h5-mobile-api.biligame.com`。`www.bilibili.com`、`raw.githubusercontent.com`、`accounts.google.com` 始终收到模拟源站证书。此结论针对只装这两个模块且没有额外解密主机的配置。

| 场景 | 通用广告请求 | B 站模拟响应 | 使用内核签发的证书 |
| --- | --- | --- | --- |
| 通用在前、B 站在后 | 拒绝 | 处理生效 | 5 个指定主机 |
| B 站在前、通用在后 | 拒绝 | 处理生效 | 同上 |
| 只停用通用模块 | 到达源站 | 处理生效 | 同上 |
| 只停用 B 站模块 | 拒绝 | 原样返回 | 0 个，8 个业务主机均收到源站证书 |

每种场景分别用 HTTP 和 CONNECT 验证 84 个广告/追踪样本、163 个正常/例外/边界样本。另对 `c.gdt.qq.com`、`hm.baidu.com`、`events.hotjar.io` 和 `ads-img-al.xhscdn.com` 发起真实 TLS 连接：通用模块启用时，连接在上游代理收到请求前终止；停用后，4 个主机都能完成 TLS 和 HTTP/2 请求。

| B 站接口，HTTP/2 | 正常主机名 | `:authority` 显式带 `:443` |
| --- | --- | --- |
| `/x/v2/splash/list` | 本地返回空开屏列表，源站未收到请求 | 原开屏规则漏匹配 |
| `/x/v2/feed/index` | 删除模拟广告项，保留普通视频项 | 原信息流规则漏匹配 |
| `PlayPause` | 本地返回空 gRPC 帧，状态 0 | 同样生效 |
| `AIRelateAsync` | 脚本删除广告字段，保留推荐字段，状态 0 | 同样生效 |

显式端口现象在单开 B 站模块时也能复现。这里保留原模块及其导入链接。测试覆盖指定接口和模拟数据，无法保证不同客户端版本的所有广告位都遵循相同协议。

**发布后复核**：从公开 `main` 链接下载两个模块及 B 站模块所引用的固定脚本，并从全新克隆的仓库重跑联测，结果与存档一致。另用空缓存启动双模块，让内核自行下载 B 站脚本，状态由 `fetching` 变为 `ok`，文件 SHA-256 与固定脚本一致，再用该缓存完成上述 TLS 和 HTTP/2 验证。

## 2. 规则、放行和加载

[构建报告](../reports/build_report.json) · [静态检查](../reports/static_check.json) · [内核检查](../reports/core_check.json) · [完整解析](../reports/core_readmodule.json) · [功能测试](../reports/functional_test.json)

- 与[已发布的 V1](https://github.com/PhonetoFR/flclash-domain-adblock/tree/a5c8dd2de0d4b30cc7188bdccf3b1eee7b261a52)相比，从 2,667 条增加到 **4,452 条**：2,488 条 `DOMAIN-SUFFIX`、1,964 条 `DOMAIN`，全部为 `REJECT`。模块 159,851 字节。新增 72 条后缀、1,724 条精确规则，去掉 11 条旧后缀。其中 114 个精确主机原本由旧后缀覆盖，包括 `e.qq.com` 下的 4 个主机和 `criteo.com` 下的 110 个主机。
- 21 项离线测试通过，覆盖旧版配置升级、上游变动、审核范围、例外、导出和重建。[来源清单](../reports/rules_manifest.csv)逐行校验，快照、审核列表、六份本地原文哈希和重算结果一致。使用不同的 Python 哈希种子和输出目录验证离线重建，模块、两种 YAML、域名文本、清单和构建报告逐字节一致。静态检查无重复、冗余、冲突和非域名规则。
- 普通 HTTP 拒绝样本返回 `502`，CONNECT 隧道内的本地探针断开，模拟源站无请求；放行样本的两种请求都返回 `200` 并核对路径和响应体。CONNECT 内的探针使用明文，TLS 验证单独见第 1 节。
- 全量 HTTP 检查包括 **6,940 个应拦目标**（4,452 个规则主机及 2,488 个后缀的合成子域），**2,694 个应放目标**（精确规则的合成子域、受保护根域、例外及其合成子域，去重后）。双模块通用在前、普通配置列表、HTTP 下载的文本规则集和内核生成的本地 MRS 均通过全部 9,634 项检查。测试数反映匹配边界，不代表真实广告数。

| 加载方式 | 结果 |
| --- | --- |
| `.sgmodule` | 解析为 Surge，规则与实际路由表逐条一致。显式向内核传入模块时，即使 `mitm.enable: false` 也可验证路由；[v0.9.6 客户端](https://github.com/concord-net/FlClash/blob/v0.9.6/lib/common/task.dart#L327-L346)在这一状态下不会传模块。 |
| [兼容两个入口的 YAML](../profiles/FlClash-Domain-AdBlock.yaml) | 独立配置：`config.validate` 无问题，`profile.inspect` 为 4,452 条规则、0 个代理、无 `MATCH`。只添加回环监听和主机映射，验证了 9,634 个目标。模块入口：解析为 Stash，4,452 条规则、0 行忽略，与 `.sgmodule` 的实际路由逐条一致。 |
| [YAML 规则列表](../rules/FlClash-Domain-AdBlock.yaml) | 保留自定义规则优先级：前置的 `sub.1rx.io` 例外生效，`1rx.io` 仍拒绝；后置自定义拒绝 `www3.doubleclick.net`、`api.branch.io` 也生效。移除列表后 84 个拦截样本全部到达模拟源站。 |
| [域名文本规则集](../rules/FlClash-Domain-AdBlock.txt) | HTTP 下载一次，84,415 字节，加载 4,452 条。普通主机名为精确匹配，`+.` 前缀含本域与子域。另验证内核生成的 50,438 字节 MRS 缓存；不发布依赖特定内核的缓存文件。 |

**四行忽略问题**：用 `mitm.readModule` 读取[旧 YAML](https://github.com/PhonetoFR/flclash-domain-adblock/blob/dcd07e6641f811054fed8187ed2c852451fb729d/profiles/FlClash-Domain-AdBlock.yaml)时复现了 `mode: rule`、`proxies: []`、`mitm:` 和 `- MATCH,DIRECT` 四条忽略记录。新版只保留 `rules:` 和原有的拒绝规则。独立配置在规则模式下[匹配结束后默认直连](https://github.com/concord-net/concord/blob/1a5fa60285bc2a864a5cd539c55a81f13b31eba0/crates/tunnel/src/route.rs#L425-L429)；作为模块时还会继续匹配原配置的分流规则。

单独用 README 中的远程规则集示例验证了 GitHub 下载。空缓存启动后 `DomainAds` 从 0 条自动变为 4,452 条，下载文件与发布版本逐字节一致；手动更新和使用本地缓存重启也都加载了 4,452 条。内核[异步加载规则集](https://github.com/concord-net/concord/blob/1a5fa60285bc2a864a5cd539c55a81f13b31eba0/crates/engine/src/resources/rule_providers.rs#L570-L645)，首次下载完成前，普通配置中的这条 `RULE-SET` 可能尚未生效。通用 `.sgmodule` 直接内含所有规则。

## 3. V1 与 V2：同一批域名的离线对比

[完整计算结果和输入 SHA-256](../reports/coverage.json) · [比较程序](../tools/compare_coverage.py)

数字为命中的**不同主机名数量**。不运行网站、不加载外部脚本、不按访问量加权。列表间存在重叠，部分样本也用于挑选和审查候选；不能推算浏览广告减少百分比、真机误拦率或网页测试得分。

| 样本 | 主机数 | V1 命中 | V2 命中 |
| --- | ---: | ---: | ---: |
| EasyList China，纯域名条目 | 5,823 | 3 | 635 |
| EasyPrivacy，纯域名条目 | 43,663 | 900 | 1,061 |
| Exodus，移动广告 | 174 | 93 | 112 |
| Exodus，统计分析 | 225 | 78 | 81 |
| Exodus，用户画像 | 38 | 11 | 12 |
| Disconnect，广告 | 2,767 | 609 | 632 |
| Disconnect，统计分析 | 528 | 80 | 84 |
| Umbrella 中落入 Disconnect 广告范围的主机 | 25,193 | 8,549 | 8,804 |
| Umbrella 中落入 Disconnect 统计范围的主机 | 5,895 | 1,165 | 1,286 |
| 本项目定向广告与追踪回归样本 | 84 | 18 | 84 |
| 本项目应放行的回归样本（越少越好） | 163 | 18 | 0 |

两个 Umbrella 分类取并集后共 31,081 个主机，命中 9,714 → 10,090；增加 600 个，减少 224 个。减少的 221 个来自对 `criteo.com` 整域拦截的收窄，其余为两个风控主机及一个登录入口。**取舍**：保留了登录和隐私设置等功能，也可能漏掉未单列的投放子域。

另外核对 2026-11 全球 CrUX 来源地址，规范化并去重得到 998,914 个主机，命中 106 → 112。两版在最高 1,000 档均未命中。全部档位新增 13 个、移除 7 个，具体名称见报告。审查中保护了 `apps.pubmatic.com`、`adfox.yandex.ru`、`hq1.appsflyer.com` 等管理页面和 Criteo 隐私选择入口。热门来源也含广告跳转和投放页面，命中不等于误伤。

### 样本说明

- [EasyList China](https://raw.githubusercontent.com/easylist/easylistchina/07b3e3bf49873d03af774720145380d978900f9e/easylistchina.txt) 和 [EasyPrivacy](https://easylist.to/easylist/easyprivacy.txt)（版本 `202612191428`）：只解析无修饰符的纯域名规则，并扣除可识别的例外。本版 AdGuard 来源已经整合部分 EasyList China 和 EasyPrivacy 内容，这两项有明显来源重叠。
- [Exodus Privacy](https://reports.exodus-privacy.eu.org/api/trackers)：仅拆分 `network_signature` 的 `|` 分支，将转义的点还原，保留可按普通主机名解释的分支；未执行正则。不同标签可能共享同一主机。
- [Disconnect](https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/936fe696da51e27efee487cca68bcbae474e3003/services.json)（Disconnect, Inc.，CC BY-NC-SA 4.0）取 Advertising、Analytics 里的域名。[Cisco Umbrella](https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip) 使用 2026-12-19 下载的 `top-1m.csv`，按标签边界筛出上述域名或其子域。该分组只说明主机所属范围，无法判定每个请求用途。
- [CrUX 全球名单](https://raw.githubusercontent.com/zakird/crux-top-lists/a0a59c5ec8d35e19975f04c456719b14769698d7/data/global/202611.csv.gz)来自 [zakird/crux-top-lists](https://github.com/zakird/crux-top-lists)。去掉协议、端口后合并同一主机，保留排名最高的一档。

## 4. 双模块性能

固定 B 站模块、脚本、HTTPS 解密和 HTTP/2，替换 V1 或 V2 通用模块。每轮轮换顺序、启动新内核。表中是 **16 轮各项统计量的中位数**，变化按未格式化的中位数计算。包含额外的普通配置文本和 MRS 对照，详细轮次和文件摘要见[性能报告](../reports/benchmark.json)，方法见[测量脚本](../tools/benchmark.py)。

| 指标 | V1 + B 站 | V2 + B 站 | 变化 |
| --- | ---: | ---: | ---: |
| 配置应用至引擎启动 | 105.95 ms | 111.93 ms | +5.99 ms |
| HTTP 测试后内核常驻内存 | 26.29 MiB | 26.87 MiB | +0.58 MiB |
| HTTP/2 测试后内核常驻内存 | 29.97 MiB | 30.83 MiB | +0.86 MiB |
| 正常 HTTP 请求 P95 | 951.01 µs | 964.28 µs | +1.39% |
| 正常 HTTP 吞吐 | 1,317.03 次/秒 | 1,297.21 次/秒 | −1.51% |
| 每千次正常 HTTP 请求的内核 CPU 时间 | 345.83 ms | 350.00 ms | +1.21% |
| 广告拒绝吞吐 | 2,835.49 次/秒 | 2,836.20 次/秒 | +0.03% |
| 普通网页 TLS 透传 P95 | 8.617 ms | 8.694 ms | +0.89% |
| B 站信息流解密及改写 P95 | 10.566 ms | 10.625 ms | +0.56% |
| B 站 `AIRelateAsync` 解密及脚本 P95 | 11.050 ms | 11.404 ms | +3.20% |

- 每轮每版本使用 30 个正常主机预热 150 次，再发 2,400 次正常 HTTP 请求和 300 次两版共同拦截的广告请求。检查源站到达数、差异样本、模块状态和实际路由表。常驻内存取自独立内核的 `smaps_rollup`，CPU 仅计内核进程。
- 双模块另测 3 类 HTTPS 请求。每轮每类预热 15 次、测量 180 次；每次新建 CONNECT、TLS 和 HTTP/2 会话并核对响应。对应吞吐变化依次为 −0.23%、−1.04%、−0.34%。整个测试串行发起，不衡量并发上限、网络带宽或视频解码。
- 加载计时排除了进程创建、CA 生成和 B 站脚本首次下载。HTTP/2 测试后的内存读数也包含证书、连接和脚本缓存。本次各项中位数均在预设范围内（额外常驻内存 ≤10 MiB、加载增量 ≤500 ms、P95 增幅与吞吐降幅 ≤5%）。
- 单轮会受系统负载影响，例如脚本请求的 P95 在 V1 为 10.09–12.93 ms，V2 为 10.31–15.30 ms。这些是本机对照观测值，不能当作手机上的性能保证。

## 5. 边界

- 本机内核对原样传入的 `1rX.iO`，普通域名列表与模块均出现放行；小写 `1rx.io` 被拒绝。文本规则集及其 MRS 缓存对测试的 4 个混合大小写样本都能拒绝。
- 通用模块依赖能识别的主机名。只看到 IP、应用绕过代理、命中本地缓存或部分 QUIC 场景可能漏拦。共享主机上的正文、广告或错误上报无法按请求路径区分，域名规则也无法隐藏页面元素、空位或视频中已合成的推广。
- 放行表示未被通用规则拒绝，最终出口由现有配置决定。[模块规则在普通配置规则之前](https://github.com/concord-net/concord/blob/1a5fa60285bc2a864a5cd539c55a81f13b31eba0/crates/config/src/mitm/modules.rs#L294-L345)。需要前置自定义例外时，使用普通配置方式并停用重复的通用模块。

## 6. 复现

仓库根目录执行。前三步只需 Python 3.10+ 标准库。内核相关脚本可指定 `--core /path/to/FlClashCore`。双模块联测和性能测试还使用 Node.js（本次为 v24.15.0）与 OpenSSL 命令行；常驻内存和 CPU 测量依赖 Linux `/proc`。

```sh
python3 tools/build_module.py \
  --rules-out rules/FlClash-Domain-AdBlock.yaml \
  --profile-out profiles/FlClash-Domain-AdBlock.yaml \
  --provider-out rules/FlClash-Domain-AdBlock.txt
python3 tools/validate_module.py
python3 tools/test_domain_module.py
python3 tools/core_check.py
python3 tools/functional_test.py \
  --rules-file rules/FlClash-Domain-AdBlock.yaml \
  --profile-file profiles/FlClash-Domain-AdBlock.yaml \
  --provider-file rules/FlClash-Domain-AdBlock.txt
```

另取以下三份固定版本文件存到临时目录，不需要安装测试证书：

```sh
work=$(mktemp -d)
raw=https://raw.githubusercontent.com/PhonetoFR
curl -fsSL "$raw/flclash-domain-adblock/a5c8dd2de0d4b30cc7188bdccf3b1eee7b261a52/modules/FlClash-Domain-AdBlock.sgmodule" -o "$work/v1.sgmodule"
curl -fsSL "$raw/flclash-mitm-adblock/d2ea97189145f3207fae5ef3faa340192c9bbfcc/modules/FlClash-Bili-AdBlock.stoverride" -o "$work/bili.stoverride"
curl -fsSL "$raw/flclash-mitm-adblock/9f8e1e1a9ad11f1b7571418bfb95db9699f8288a/scripts/bili-video-ads.js" -o "$work/bili.js"
python3 tools/dual_module_test.py --bili "$work/bili.stoverride" --script "$work/bili.js"
python3 tools/dual_module_test.py --bili "$work/bili.stoverride" --script "$work/bili.js" \
  --module profiles/FlClash-Domain-AdBlock.yaml --out reports/dual_module_yaml.json
python3 tools/benchmark.py --bili "$work/bili.stoverride" --script "$work/bili.js" \
  --baseline "$work/v1.sgmodule" --rounds 16 --requests 2400 --https-requests 180
```

要复核外部样本，按第 3 节链接取文件，按下方名称存到同一临时目录。CrUX 保留 gzip，Umbrella 解压为 CSV。滚动下载地址可能变化，应先核对 `coverage.json` 的 `input_sha256`。构建规则不需要这些数据。

```sh
python3 tools/compare_coverage.py --baseline "$work/v1.sgmodule" \
  --disconnect "$work/services.json" --exodus "$work/trackers.json" \
  --china "$work/easylistchina.txt" --privacy "$work/easyprivacy.txt" \
  --crux "$work/202611.csv.gz" --umbrella "$work/top-1m.csv"
```
