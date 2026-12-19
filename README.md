# FlClash 通用域名广告拦截

为 FlClash 提供域名级广告与追踪拦截。**保持 HTTPS 解密关闭，无需安装证书。** 规则命中时拒绝连接，未命中时沿用原配置的分流。

## 链接导入：直连版

在 FlClash 打开「配置 → ＋ → 链接」，粘贴以下地址。导入后选中这个配置，使用**规则模式**，保持 HTTPS 解密关闭。

```text
https://raw.githubusercontent.com/PhonetoFR/flclash-domain-adblock/main/profiles/FlClash-Domain-AdBlock.yaml
```

这是完整配置，可从 URL 直接导入。**它不包含代理节点，未被拦截的流量会直连。** 要同时使用现有代理订阅，请用下面的规则列表；要切回原分流，重新选中原配置即可。

## 保留现有代理与分流

**[下载 YAML 规则](https://raw.githubusercontent.com/PhonetoFR/flclash-domain-adblock/main/rules/FlClash-Domain-AdBlock.yaml)** · [在 GitHub 查看规则](rules/FlClash-Domain-AdBlock.yaml)

1. 备份现用配置，打开上面的 YAML 文件。下载的内容只有 `- DOMAIN,…,REJECT` 和 `- DOMAIN-SUFFIX,…,REJECT` 列表项。
2. 将列表项合并到现有配置的 `rules:` 下，与原规则保持相同缩进。放在需要优先生效的自定义规则之后、常规分流与 `MATCH` 之前。若使用 FlClash 自定义配置的「规则 → 快速编辑」，只粘贴列表项，并保留已有规则。
3. 保存并应用配置，切换到**规则模式**。要停用拦截，移除这一批规则或恢复备份；更新规则时，用最新版替换旧列表。直接编辑订阅配置的内容可能被订阅更新覆盖。

下载链接提供的是 YAML 片段，不能作为完整订阅导入。FlClash v0.9.6 在关闭 HTTPS 解密时不会下发「MITM → 模块」里的文件，所以日常使用请选上面的普通配置入口。[Surge 格式 `.sgmodule`](modules/FlClash-Domain-AdBlock.sgmodule) 是同一批规则的另一种输出。

## 规则与验证

共 **2,667 条**：2,427 条 `DOMAIN-SUFFIX` 匹配域名及其子域，240 条 `DOMAIN` 仅匹配指定域名。以 AdGuard DNS filter 为基础，用 Peter Lowe 或 AdAway 的 hosts 交叉筛选；上游例外和[本地放行列表](sources/allowlist.list)用于缩小拦截范围，不会强制直连。

Linux 上使用 FlClash v0.9.6 自带的 Concord 内核、保持解密关闭，验证了 **5,094 个应拦目标**和 **841 个应放目标**，也测试了规则优先级和回滚。范围与复现步骤见[验证报告](docs/verification_report.md)。同域名提供的广告和业务内容无法按路径区分；仅有 IP 或内核收到混合大小写主机名时可能漏拦。

遇到误拦，可在 [Issues](https://github.com/PhonetoFR/flclash-domain-adblock/issues) 提供域名、受影响的功能和 FlClash 版本。

## 离线重建

在仓库根目录使用 Python 3.10+，无需下载原始过滤器或安装第三方依赖：

```sh
python3 tools/build_module.py \
  --rules-out rules/FlClash-Domain-AdBlock.yaml \
  --profile-out profiles/FlClash-Domain-AdBlock.yaml
python3 tools/validate_module.py
python3 tools/test_domain_module.py
```

如需自定义放行，编辑 `sources/allowlist.list` 后重建并替换旧列表。上游版本、快照与更新方法见[来源说明](sources/SOURCES.md)。许可见 [GPL-3.0](LICENSE) 和[第三方来源与许可](NOTICE.md)。
