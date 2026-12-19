# FlClash 通用域名广告拦截 · 轻量版 V2

拦截网页和手机应用中的广告请求、统计上报与追踪。**4,452 条域名规则，约 156 KiB**。可以与[哔哩哔哩专项模块](https://github.com/PhonetoFR/flclash-mitm-adblock)同时使用，保留现有代理订阅和分流。

## 开着 HTTPS 解密，和 B 站模块一起用

**通用模块 · 复制下面这一行**

```text
https://raw.githubusercontent.com/PhonetoFR/flclash-domain-adblock/main/modules/FlClash-Domain-AdBlock.sgmodule
```

1. FlClash → 工具 → 进阶配置 → MITM → 模块 →「＋」→「从 URL 导入」。已导入上面的模块或 `profiles/FlClash-Domain-AdBlock.yaml`？直接在通用模块详情点「更新」，两者只启用一个。
2. 保持**规则模式、HTTPS 解密、HTTP/2** 开启。启用通用模块和原来的 B 站模块，顺序不限。无需更换现有配置，也无需为通用模块另装证书。
3. 检查通用模块详情：规则 `4452` 条，没有「忽略的行」。B 站模块的「远程文件」里应显示脚本已下载。
4. 在应用访问控制里确认目标应用经过 FlClash。**浏览器如果已被排除，网页流量也会绕过通用规则。**

<details>
<summary>还没安装 B 站模块？展开查看原导入链接</summary>

```text
https://raw.githubusercontent.com/PhonetoFR/flclash-mitm-adblock/main/modules/FlClash-Bili-AdBlock.stoverride
```

在同一模块入口单独导入。B 站模块需要客户端信任本机 FlClash 生成的 CA，并授权已核对的脚本。请按[原仓库说明](https://github.com/PhonetoFR/flclash-mitm-adblock#readme)设置。无需手动添加全局解密通配符，也请保留服务器证书校验。

</details>

**解密范围**：通用模块只含域名规则，不添加解密主机、证书、脚本、远程文件或 URL 重写。仅启用这两个模块且没有自定义解密主机时，B 站模块声明的 5 个主机负责处理开屏、信息流、暂停广告和播放器下方横幅；`www.bilibili.com` 不在解密名单内。其他应用若访问这 5 个主机，仍可能收到 FlClash 签发的证书。

## V2 改了什么

- **网页**：增加中文站点广告子域、展示广告和竞价接口，如 `ad-api.cnblogs.com`、`bidder.taboola.com`。
- **手机应用**：补充腾讯广告、百度移动广告、穿山甲、快手、Unity Ads 及部分手机厂商广告接口。
- **统计追踪**：增加百度统计、CNZZ、Clarity、Hotjar、部分友盟和 Adjust 的采集主机。
- **减少误拦**：将 `e.qq.com`、`criteo.com` 的整域拦截收窄到具体主机，保护登录、推送、支付风控、隐私选择、B 站播放和模块更新等接口。[放行列表](sources/allowlist.list)仅从拦截集合排除域名，流量仍走原分流。

Linux 上用 FlClash v0.9.6 自带内核验证了两种模块顺序、独立停用、TLS 证书范围和 B 站模拟响应。**6,940 个预期拒绝目标、2,694 个预期放行目标**均符合预期，包含合成子域。具体样本、性能对比和限制见[验证报告](docs/verification_report.md)。

## 关闭 HTTPS 解密时怎么用

FlClash v0.9.6 关闭解密后[不会向内核下发 MITM 模块](https://github.com/concord-net/FlClash/blob/v0.9.6/lib/common/task.dart#L327-L346)。只需要通用拦截时，可以用以下普通配置入口，无需安装 CA。**同一批通用规则选一种方式即可。**

### 直接导入，无代理节点

「配置 → ＋ → 链接」导入并选中，使用规则模式。**单独选作配置时没有代理节点，未拦截的流量由内核默认直连。** 需要代理节点时请保留原订阅，改用下一节。

```text
https://raw.githubusercontent.com/PhonetoFR/flclash-domain-adblock/main/profiles/FlClash-Domain-AdBlock.yaml
```

### 保留现有订阅，自行合并

先备份配置，使用能随订阅更新保留的自定义配置。下列内容均为片段，不能整份导入「模块」或当作完整订阅。

- **本地列表**：[下载 YAML 列表](https://raw.githubusercontent.com/PhonetoFR/flclash-domain-adblock/main/rules/FlClash-Domain-AdBlock.yaml)，合并到原配置 `rules:` 下，放在自定义例外之后、常规分流和 `MATCH` 之前。更新时替换旧列表。
- **远程规则集**：把下面的 `DomainAds` 合并到已有 `rule-providers:`，把 `RULE-SET` 行合并到原 `rules:` 的相应位置。保留原有的其他规则和兜底策略。此方式需要能下载[文本规则集](rules/FlClash-Domain-AdBlock.txt)。

```yaml
rule-providers:
  DomainAds:
    type: http
    behavior: domain
    format: text
    url: https://raw.githubusercontent.com/PhonetoFR/flclash-domain-adblock/main/rules/FlClash-Domain-AdBlock.txt
    path: ./ruleset/FlClash-Domain-AdBlock.txt
    interval: 86400
rules:
  - RULE-SET,DomainAds,REJECT
  # 在这里保留原有分流和 MATCH
```

首次加载远程规则集时，`DomainAds` 可能短暂显示 `0` 条。等下载完成后应显示 `4452` 条；若一直是 `0`，检查能否打开上面的 `url`，再更新规则集。使用 `.sgmodule` 的用户无需添加 `DomainAds`。

## 排查与回滚

- **忽略了 `mode`、`proxies`、`mitm` 和 `MATCH,DIRECT`**：旧版 `profiles/` 链接已修复。在「模块」里打开这项，点「更新」并重新进入详情。新版 YAML 只含 `rules:`，作为模块时未命中请求继续走原分流。若用的是旧版固定链接，可点「来源」换成页首的 `.sgmodule` 地址。本地文件请停用旧副本后从 URL 导入。
- **有广告没拦住**：先在 FlClash 连接记录里检查请求是否经过代理、主机名和命中规则。域名规则无法区分同一主机上的广告与正文，也不隐藏页面空位。仅有 IP、主机名大小写、缓存、部分 QUIC 流量和视频内嵌推广均可能影响结果。
- **某个功能异常**：先单独停用通用模块，重启目标应用重试。模块规则排在普通配置规则之前。需要自行例外时，可改用上面的普通配置，或在 `sources/allowlist.list` 添加域名后重建。[反馈问题](https://github.com/PhonetoFR/flclash-domain-adblock/issues)时请提供应用、受影响功能、版本和域名；请勿上传令牌、Cookie、证书私钥或完整订阅。
- **想回到 V1**：停用 V2，再从[固定版本链接](https://raw.githubusercontent.com/PhonetoFR/flclash-domain-adblock/a5c8dd2de0d4b30cc7188bdccf3b1eee7b261a52/modules/FlClash-Domain-AdBlock.sgmodule)导入 V1。B 站模块可继续使用。

## 离线重建

在仓库根目录使用 Python 3.10+ 标准库。默认从仓库内的精简快照构建：

```sh
python3 tools/build_module.py \
  --rules-out rules/FlClash-Domain-AdBlock.yaml \
  --profile-out profiles/FlClash-Domain-AdBlock.yaml \
  --provider-out rules/FlClash-Domain-AdBlock.txt
python3 tools/validate_module.py
python3 tools/test_domain_module.py
```

[来源与更新](sources/SOURCES.md) · [逐条来源清单](reports/rules_manifest.csv) · [复现验证](docs/verification_report.md) · [GPL-3.0](LICENSE) · [第三方许可](NOTICE.md)
