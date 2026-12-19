# 轻量版 V2：来源、筛选和更新

默认构建读取[精简快照](snapshot/domains.csv)、[快照锁](snapshot/lock.json)、[审核列表](reviewed.list)和[放行列表](allowlist.list)，无需联网。下面的过滤器只在构建和核验时使用；通用模块运行时没有这些下载依赖。

## 本版输入

前 3 份沿用 2026-12-18 的 V1 原文，后 3 份于 2026-12-19 加入。表中链接尽可能指向固定版本，已与锁文件中的 SHA-256 核对。第三方许可见 [NOTICE](../NOTICE.md)。

| 来源 | `sources/` 下的文件 | 版本或提交 | 解析后域名数 |
| --- | --- | --- | ---: |
| [AdGuard DNS filter](https://raw.githubusercontent.com/AdguardTeam/HostlistsRegistry/9091e5479e4bbf939363c9d80ea0b8ede4aaac6b/assets/filter_1.txt) | `adguard_dns_filter_1.txt` | 1.0.90.48，2026-12-18 15:09 UTC | 206,343 |
| [Peter Lowe ad servers](https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext) | `pgl_yoyo_hosts.txt` | 2026-12-18 10:03:39 GMT，滚动链接 | 3,578 |
| [AdAway default blocklist](https://raw.githubusercontent.com/AdAway/adaway.github.io/40757f166b5d1534e67400b5b93f5c822ae84319/hosts.txt) | `adaway_hosts.txt` | `40757f1` | 6,538 |
| [anti-AD](https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/b351862e46929a1e72549b94460ab46b752d7abf/adblock-for-dnsmasq.conf) | `anti-ad.conf` | 20261217132742 · `b351862` | 102,725 |
| [AdGuard Mobile Ads filter](https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/491801d63d96d0ccd336b4c4432b9c1432ca2f4e/filters/filter_11_Mobile/filter.txt) | `adguard_mobile_11.txt` | 11 · `491801d` | 891 |
| [AdGuard Chinese filter](https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/491801d63d96d0ccd336b4c4432b9c1432ca2f4e/filters/filter_224_Chinese/filter.txt) | `adguard_chinese_224.txt` | 224 · `491801d` | 5,947 |

这些来源有重叠。例如，AdGuard DNS 已整合部分 Mobile Ads、EasyList 和 EasyPrivacy，中文过滤器也收录了 EasyList China 的规则。多份列表收录用于控制候选范围，不能视作相互独立的投票。

## 从候选到规则

1. 仅接受有效 ASCII 主机名。AdGuard 拦截项只解析完整的 `||domain^`，跳过路径、修饰符、通配和正则。Peter Lowe 与 AdAway 仅接受指向本机或空地址的 hosts 记录；anti-AD 仅取 `address=/domain/`。不复制脚本、页面元素隐藏和 URL 匹配规则。
2. 基础候选为 **AdGuard DNS ∩（Peter Lowe ∪ AdAway）**，本版共 2,464 个。先检查例外和受保护根域，再决定是否可以使用 `DOMAIN-SUFFIX`。
3. 扩展后缀必须在 `reviewed.list` 标为 `suffix`，并被 AdGuard DNS 和 anti-AD 直接列出。其余扩展只生成 `DOMAIN`。审核范围如下：

   | 标记 | 条目数 | 生效条件 |
   | --- | ---: | --- |
   | `suffix` | 72 | 上述双重收录的专用域名；有例外时继续收窄。 |
   | `hosts` | 138 | AdGuard DNS 列出父域；只取 Peter Lowe 或 AdAway 明确列出的子域，过滤常见登录、后台、隐私等标签。父域自身保留。 |
   | `exact` | 417 | AdGuard DNS 覆盖，并有 anti-AD 覆盖、hosts 点名或 Mobile Ads 点名；也接受 hosts 与 anti-AD 同时直接列出的主机。只拒绝该主机。 |

4. 对自动筛出的精确主机，专用广告或采集标签要求 AdGuard DNS 与 anti-AD 或 Mobile Ads 共同列出。中文补充要求 AdGuard DNS、anti-AD、Chinese 同时列出，并过滤已知托管区域、共享资源、登录、下载等标签和疑似注册域名。这两条自动补充路径都会跳过 `hosts` 和 `exact` 指定的范围。`hosts` 下另行标为 `exact` 的子域按其独立审核条件生效。筛选代码和标签集合见[构建器](../tools/build_module.py)。标签检查仅在构建时执行。
5. AdGuard DNS 可识别的域名例外、通配例外的固定后缀、`||host^$badfilter` 和本地放行域名都保护本域及子域。Mobile Ads、Chinese 中的同类例外只剔除本来源的相关证据。未解析的 DNS 例外计入 `unsupported-exception`，本版有 2 条。域名过滤无法完整表达按路径或上下文生效的例外。
6. 后缀若会覆盖受保护的子域，则收窄为精确规则，只补回有依据的具体子域。`hosts`、`exact` 的范围限制在后续上游扩大时仍有效。去除父域已覆盖的规则，再按域名排序。**不生成 `DIRECT` 例外或兜底规则**。`profiles/` 下的 YAML 只含 `rules:`，作为模块时保留原分流；单独作为规则模式配置时使用内核默认直连。

## 核验和更新

[快照](snapshot/domains.csv)保留 7,089 个必要域名及来源标记，含候选、父域依据和上游例外。快照中 `adguard_dns`、`anti_ad` 表示直接列出；[逐条清单](../reports/rules_manifest.csv)的 `adguard_rule` 和 `anti_ad_rule` 写出实际依据，可以是父域。`in_adguard_dns` 表示上游规则覆盖。在 4,452 条最终规则里，25 条精确主机由 hosts 和 anti-AD 共同支持，其他均有 AdGuard DNS 依据。

- **重建当前版本或自定义放行**：按 [README](../README.md#离线重建) 执行。只调整 `allowlist.list` 时不刷新快照。[构建报告](../reports/build_report.json)中的 `allowlist_domains_sha256` 对规范化、去重、排序后的放行域名计算，用 LF 分隔，无末尾换行。
- **复核原文**：将本版 6 份原文按表中名称保存，执行 `python3 tools/build_module.py --verify-sources`。会核对原始字节、审核列表、解析统计和重算快照。Peter Lowe 的在线文件会变化，核验历史原文需使用对应留档；普通离线重建不受影响。
- **更新上游或更改审核范围**：下载并检查新原文。Windows 可运行 `powershell -File tools/fetch_sources.ps1` 获取滚动版本。复核 `reviewed.list`，再执行：

  ```sh
  python3 tools/build_module.py --refresh-snapshot \
    --rules-out rules/FlClash-Domain-AdBlock.yaml \
    --profile-out profiles/FlClash-Domain-AdBlock.yaml \
    --provider-out rules/FlClash-Domain-AdBlock.txt
  ```

  检查新增后缀、收窄项、例外和文件变化，按[验证报告](../docs/verification_report.md)重跑测试。审核条目失去必要来源时构建会报错。超过 5,000 条或模块大于 180 KiB 时，构建会停止，需重新评估误伤和性能。

参考：[AdGuard DNS 过滤语法](https://github.com/AdguardTeam/AdGuardHome/wiki/Hosts-Blocklists) · [FlClash v0.9.6 模块下发](https://github.com/concord-net/FlClash/blob/v0.9.6/lib/common/task.dart#L327-L346) · [Concord 模块顺序](https://github.com/concord-net/concord/blob/1a5fa60285bc2a864a5cd539c55a81f13b31eba0/crates/config/src/mitm/modules.rs#L294-L345)
