# 可选：更新过滤器原文。普通离线重建无需下载，脚本不修改已锁定的快照。

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dst = Join-Path $root 'sources'
New-Item -ItemType Directory -Force -Path $dst | Out-Null

$items = @(
    @{ u = 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt'; f = 'adguard_dns_filter_1.txt' },
    @{ u = 'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext'; f = 'pgl_yoyo_hosts.txt' },
    @{ u = 'https://adaway.org/hosts.txt'; f = 'adaway_hosts.txt' },
    @{ u = 'https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/adblock-for-dnsmasq.conf'; f = 'anti-ad.conf' },
    @{ u = 'https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_11_Mobile/filter.txt'; f = 'adguard_mobile_11.txt' },
    @{ u = 'https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_224_Chinese/filter.txt'; f = 'adguard_chinese_224.txt' }
)

foreach ($i in $items) {
    $out = Join-Path $dst $i.f
    curl.exe -fsS -L --max-time 180 -o $out $i.u
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $($i.f)" }
    '{0,-32} {1,10} bytes' -f $i.f, (Get-Item $out).Length
}

Write-Host '核对下载内容和版本后，使用 python tools/build_module.py --refresh-snapshot 更新快照。'
