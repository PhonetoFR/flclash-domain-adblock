# 通用域名模块验证报告

验证对象：[FlClash-Domain-AdBlock.sgmodule](../modules/FlClash-Domain-AdBlock.sgmodule) 和同一构建导出的 [YAML 规则列表](../rules/FlClash-Domain-AdBlock.yaml)。2026-12-19 在 Linux 上使用 FlClash **0.9.6+2026121510** 自带的 FlClashCore（Concord 0.1.0）实测。

**全程 `mitm.enable: false`**，未生成、安装或使用 CA。内核运行在独立进程、临时目录和回环端口。通过临时 `hosts` 将测试域名映射到 `127.0.0.1`，没有向外部广告、登录、支付或视频服务器发出测试请求。

## 1. 构建和静态检查

- [构建报告](../reports/build_report.json)：2,427 条 `DOMAIN-SUFFIX` 和 240 条 `DOMAIN`，全部使用 `REJECT`。与原有通用模块相比，11 个后缀被移除，26 个后缀收窄为精确匹配。补入的 214 个精确子域原来均被相应父域覆盖。
- [静态检查](../reports/static_check.json)：仅一个 `[Rule]`，UTF-8 无 BOM、LF，重复、冗余、非法规则、警告均为 0。全量核对 [2,667 行清单](../reports/rules_manifest.csv) 和 [来源快照](../sources/snapshot/domains.csv)，无不一致。
- 三份本地原文的 SHA-256 和重算快照与 [lock.json](../sources/snapshot/lock.json) 一致。分别在不同输出目录、不同 Python 哈希种子下构建，模块、YAML 列表、清单和构建报告逐字节相同。离线回归测试还覆盖不含原文的重建、快照损坏和来源漂移。
- 模块与快照的 SHA-256 见[构建报告](../reports/build_report.json)，YAML 列表的 SHA-256 见[功能测试记录](../reports/functional_test.json)。

## 2. 加载路径

| 方式 | 结果 |
| --- | --- |
| 内核直接接收 `mitm.modules` 中的 `.sgmodule` | `mitm.readModule` 识别为 Surge；2,667 条规则全部解析并生效。忽略项、拒收项、脚本、远程资源、警告均为 0。 |
| 普通配置 `rules`，完全不传 `mitm.modules` | 读入导出的 YAML 列表。内核实际路由表与模块的类型、域名、策略及顺序逐条相同，原配置的 `MATCH` 仍在最后。 |
| [可从链接导入的完整直连配置](../profiles/FlClash-Domain-AdBlock.yaml) | 通过 FlClash 的内核配置校验 (`config.validate`)，规则列表和 `MATCH,DIRECT` 均加载成功。加上本地测试监听和回环映射后通过 HTTP、CONNECT 及全量 HTTP 探针。 |

原始结果：[内核检查](../reports/core_check.json)、[解析明细](../reports/core_readmodule.json)。FlClash v0.9.6 的[客户端实现](https://github.com/concord-net/FlClash/blob/v0.9.6/lib/common/task.dart)在关闭 HTTPS 解密时不下发 `mitm.modules`。因此在客户端保持解密关闭时，应按 [README](../README.md) 使用普通配置入口。

## 3. 本地请求结果

两种加载方式均验证了普通 HTTP 请求和 HTTP CONNECT 隧道。隧道内发送本地 HTTP 探针，检查连接是否可用；未发起 TLS 握手。通过请求路径和响应体确认是否到达本地服务器。

| 样本或操作 | HTTP | CONNECT 后的探针 | 每域到达本地服务的请求 |
| --- | --- | --- | --- |
| 10 个广告样本，包括 `pagead2.googlesyndication.com`、`googleads.g.doubleclick.net`、`sub.1rx.io` | 全部 502 | 全部断开 | 0 |
| 30 个正常、例外或边界样本，包括 `api.bilibili.com`、`raw.githubusercontent.com`、`pay.weixin.qq.com`、`www.googleadservices.com`、`not1rx.io` | 全部 200 | 全部 200 | 2 |
| 禁用显式传入的模块，重试上述 10 个广告样本 | 全部 200 | 全部 200 | 2 |
| 移除普通配置中的域名列表，重试上述 10 个广告样本 | 全部 200 | 全部 200 | 2 |

普通配置另做全量 HTTP 检查：**5,094 个预期拒绝的目标均被拒绝**（2,667 个规则域名和 2,427 个后缀下的合成子域），**841 个预期放行的目标均到达本地服务**（精确规则的合成子域、受保护根域、例外及其合成子域，去重后）。详情见[功能测试记录](../reports/functional_test.json)。

另用一份带自定义规则的临时配置验证分流顺序。放在通用列表前的 `DOMAIN,sub.1rx.io,DIRECT` 优先生效，`1rx.io` 本身仍被拒绝。放在列表后的自定义拒绝规则也能命中 `www3.doubleclick.net` 和 `api.branch.io`，说明上游例外和本地放行列表都没有强制直连。`api.bilibili.com` 继续使用原来的 `MATCH` 规则。

### 已知边界

- 额外的大小写探针显示，本机内核收到原样传入的 `1rX.iO` 时两种入口均放行，小写 `1rx.io` 则拒绝。构建会统一源域名的大小写，无法控制应用交给代理的主机名格式。
- 未测试真实 App、客户端界面、QUIC 或长期运行情况。放行表示本批规则未拒绝，最终路径由用户已有配置决定。仅有 IP、广告与业务共用同一主机等情况可能漏拦。

## 4. 复现

仓库根目录执行。前 3 步只需 Python 3.10+ 标准库。最后 2 步可加 `--core /path/to/FlClashCore` 指定本机内核。

```sh
python3 tools/build_module.py --rules-out rules/FlClash-Domain-AdBlock.yaml --profile-out profiles/FlClash-Domain-AdBlock.yaml
python3 tools/validate_module.py
python3 tools/test_domain_module.py
python3 tools/core_check.py
python3 tools/functional_test.py --rules-file rules/FlClash-Domain-AdBlock.yaml
```

如保留了本版三份原文，可在第一步追加 `--verify-sources`。更新版本的步骤见[资源清单](../sources/SOURCES.md)。
