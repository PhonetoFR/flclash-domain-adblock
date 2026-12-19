# 规则来源

构建使用 2026-12-18 获取的以下三份过滤器。原始下载地址会滚动更新；日常构建只读取仓库里的精简快照和放行列表。

| 来源 | 本地原文件名 | 本版原文 |
| --- | --- | --- |
| [AdGuard DNS filter](https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt) | `adguard_dns_filter_1.txt` | 1.0.90.48，最后修改 2026-12-18T15:09:21.995Z |
| [Peter Lowe ad servers](https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext) | `pgl_yoyo_hosts.txt` | 最后更新 2026-12-18 10:03:39 GMT |
| [AdAway default blocklist](https://adaway.org/hosts.txt) | `adaway_hosts.txt` | 2026-12-18 获取 |

## 筛选与例外

- 从 AdGuard 只取无路径、无通配、无修饰符的 `||domain^` 拦截规则。域名还必须出现在 Peter Lowe 或 AdAway 的 hosts 中，才能成为后缀候选。排除非法主机名及已列出的公共后缀、共享服务根域，去除已被其他后缀覆盖的子域。
- 可识别的 AdGuard 域名例外、通配例外的固定后缀、`||host^$badfilter` 及本地 [allowlist.list](allowlist.list) 都用于保护本域和子域。若一条后缀规则会拦截某个例外，只保留有 hosts 证据的精确域名。未识别的例外记录在 `unsupported-exception`。
- [快照](snapshot/domains.csv) 保存域名交集、交集下有 hosts 证据的子域和用于缩小范围的例外。`adguard_dns`、`pgl`、`adaway` 表示原文是否直接列出该域名；`exception` 标记受保护的上游例外。[快照锁](snapshot/lock.json) 记录原文与快照的 SHA-256 和解析统计。
- [构建报告](../reports/build_report.json) 列出移除和收窄的候选；`allowlist_domains_sha256` 对规范化、去重后按字典序排列的放行域名计算，使用 LF 分隔，无末尾换行。[逐条清单](../reports/rules_manifest.csv) 记录 hosts 来源和对应的 AdGuard 原规则。收窄后的精确子域可能由 AdGuard 的父域规则覆盖。

## 更新快照

1. 按上表下载原文件到 `sources/`。Windows 也可以运行 `powershell -File tools/fetch_sources.ps1`。
2. 核实三个来源的版本和内容，执行：

   ```sh
   python3 tools/build_module.py --refresh-snapshot --rules-out rules/FlClash-Domain-AdBlock.yaml --profile-out profiles/FlClash-Domain-AdBlock.yaml
   ```

3. 检查快照、规则和报告的差异，记录获取日期，并按[验证报告](../docs/verification_report.md)重新验证。

若要核对本地三份原文是否与已记录版本一致，使用 `python3 tools/build_module.py --verify-sources`。编辑 `allowlist.list` 后只需重新生成规则，无需刷新快照。

语法和加载依据：[AdGuard DNS 过滤规则](https://github.com/AdguardTeam/AdGuardHome/wiki/Hosts-Blocklists)、[FlClash v0.9.6 配置下发](https://github.com/concord-net/FlClash/blob/v0.9.6/lib/common/task.dart)、[Concord 模块规则合并](https://github.com/concord-net/concord/blob/1a5fa60285bc2a864a5cd539c55a81f13b31eba0/crates/config/src/mitm/modules.rs)。
