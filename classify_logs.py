# -*- coding: utf-8 -*-
"""连接日志分类引擎 —— 失败连接（warning）版。

数据现在是「每天一份的 24 小时快照」，目录形如:
    <Archive>/warning_YYYY-MM-DD/raw/<SERVER>.txt   （输入）
    <Archive>/warning_YYYY-MM-DD/result/<SERVER>.txt （输出）
本脚本会自动发现 <Archive> 下所有 warning_* 日期目录，逐日出报告，
并额外跨天关联生成 <Archive>/FLEET_SUMMARY_warning.txt。

历史注意：早期版本按「一个月跨度」的合并数据校准，reason 文案里出现
「一个月的网络波动」——现已改为按当日 24h 语境措辞。
"""
import datetime as _dt
import re
import statistics
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path(__file__).resolve().parent

ORIGIN_RE = re.compile(r"^(\S+)\s{2,}(\d+)\s*$")
# 目的地行：host:port: count，>=2 次命中时可能带一段可选的时间戳后缀
# [t 首次~末次 avg=平均间隔(秒/分钟/小时) secs=命中的不同秒数]（2026-07-29 起新增字段）。
# 后缀整体可选，兼容没有该字段的旧格式/单次命中行。
DEST_RE = re.compile(
    r"^\s+(\S+?):(\d+):\s*(\d+)"
    r"(?:\s*\[t\s+(\d{2}:\d{2}:\d{2})~(\d{2}:\d{2}:\d{2})\s+avg=([\d.]+)(秒|分钟|小时)\s+secs=(\d+)\])?"
    r"\s*$"
)
EXCLUDED_RE = re.compile(
    r"^\s+\[excluded:\s*(\S+?):(\d+),\s*(\d+)\s*hits,\s*([\d.]+)%.*\]\s*$"
)
IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_AVG_UNIT_SEC = {"秒": 1.0, "分钟": 60.0, "小时": 3600.0}


def _hhmmss_to_sec(s):
    h, m, sec = (int(x) for x in s.split(":"))
    return h * 3600 + m * 60 + sec


def _timing_desc(dests, domains):
    """从候选目的地（命中最多、且带时间戳字段的那个）拼一句时间分布描述，仅用于丰富
    reason 文案给人工复核参考，不参与任何判定阈值——新旧数据都验证过，鉴权请求本身
    经常是短时间小突发，突发本身不是可疑信号。没有时间戳数据（旧格式/单次命中）返回 None。"""
    candidates = [d for d in dests if d.host in domains and d.first_s is not None]
    if not candidates:
        return None
    d = max(candidates, key=lambda x: x.count)
    span = d.last_s - d.first_s
    fh, fm, fs = d.first_s // 3600, (d.first_s % 3600) // 60, d.first_s % 60
    lh, lm, ls = d.last_s // 3600, (d.last_s % 3600) // 60, d.last_s % 60
    if d.avg_sec < 60:
        avg_str = f"{d.avg_sec:.1f} 秒"
    elif d.avg_sec < 3600:
        avg_str = f"{d.avg_sec / 60:.1f} 分钟"
    else:
        avg_str = f"{d.avg_sec / 3600:.1f} 小时"
    return (f"时间分布：{d.host} 当日请求集中在 {fh:02d}:{fm:02d}:{fs:02d}~{lh:02d}:{lm:02d}:{ls:02d}"
            f"（跨度约 {span / 3600:.1f} 小时），平均间隔 {avg_str}（仅供参考，不参与判定）。")

# 横向扫描：一个内网 origin 在某高危端口上打了多少个「互不相关的公网 IP」。
# 这些端口正常客户端几乎不会主动外连，撞见就异常，与数据跨度无关，
# 所以 24h 快照仍沿用原阈值。
HIGH_RISK_PORTS = {
    23, 2323, 3389, 445, 1433, 3306, 5900, 8291, 37215,
    52869, 7547, 1900, 6379, 135, 139, 21,
    # 2026-08-25 补充：以下端口在 07-31~08-24 的实测数据里被真实扫描者大量使用，
    # 但此前不在集合里，导致整片扫描只有 3389 那一条被抓到（见 ARCHITECTURE §11 的
    # 「已确认漏报」）。共同点是：都是「未授权即可 RCE / 直接暴露管理面」的服务端口，
    # 正常 LAN 客户端没有任何理由对多台不相关公网主机主动连这些端口。
    2375, 2376,   # Docker daemon（未授权远程 RCE，实测单日被扫 30+ 台）
    4444,         # Metasploit 默认监听
    5601,         # Kibana
    7001,         # WebLogic
    9200,         # Elasticsearch
    # 【不要加回 27017（MongoDB）】它同时落在 Steam/起源引擎的游戏服务器端口段
    # 27015-27030 里。实测有 origin 因此被判 MALICIOUS
    # （"27017 成功连接 53 个互不相关公网 IP"），但该 origin 打的是**整个 27015-27098 段**
    # （27015,27016,27018,27019,…,27098），目标全在 Valve 网段（155.133.x / 162.254.x /
    # 146.66.x）——是玩 Steam 游戏，不是扫 MongoDB。在这种满是消费级/游戏流量的数据集里，
    # 与热门应用端口段冲突的端口不能当高置信信号。同理，新增高危端口前先确认它不落在
    # 游戏/P2P/代理的常用端口段内。
    11211,        # memcached（放大攻击/未授权读）
    2181,         # ZooKeeper
    5984,         # CouchDB
    623,          # IPMI/BMC
    6667, 6697,   # IRC —— 僵尸网络 C2 常用
    5432,         # PostgreSQL
}
TELNET_PORTS = {23, 2323}
N_MIN_SUSPICIOUS = 5
N_MIN_MALICIOUS = 20
# 个别端口有一定的正常多主机用途（IRC 真有人用、PostgreSQL 开发者可能连多台），
# 给它们单独放宽阈值，避免用统一的 (5,20) 误杀。其余端口沿用 N_MIN_* 默认值。
PORT_THRESHOLDS = {
    6667: (8, 25),
    6697: (8, 25),
    5432: (8, 25),
    # 7001 在本机队有很大的**正当共用**人群：实测 20 条告警横跨 20 个互不相关客户，目标全是
    # 同一批云主机 IP，彼此还大量重叠——是某个
    # 应用/代理后端，不是扫描。精确率 0/20。加入机队共享抑制后降到 6 条，但残余的仍是同一
    # 现象（只是端点没跨过 5 节点门槛）。观察到的良性规模上限是 15 台，故按端口 22 的同一
    # 思路把阈值抬到良性天花板之上，保留它对真正大规模 WebLogic 扫描的检测力。
    7001: (20, 40),
}

# 【参与机队共享抑制的高危端口】
# 原则上高危端口不参与机队共享抑制（见 §7.2：攻击目标撞车不算豁免）——这对 telnet/RDP/
# SMB/Docker 这类「正常业务根本不会连」的端口是对的。但下面这些端口虽然确实是攻击面，
# 却**同时存在多客户共用同一台服务器的正当用途**（应用面板、托管数据库、IRC 服务器、
# 代理后端），一刀切豁免会造成误杀。
# 实测：端口 7001 在 info 侧产生了 20 条告警、横跨 20 个互不相关的客户，目标全是同一批
# 云主机 IP；其中一个目的地出现在 6 个不同节点上（已超过 FLEET_SHARED_MIN_SERVERS），
# 说明是共享服务而非各自扫描。故这些端口改为**参与**机队共享抑制：只有当目的地不是
# 机队共用基础设施时才计入横向扫描。
SHAREABLE_HIGH_RISK_PORTS = {7001, 5432, 6667, 6697, 5601, 9200, 2181, 5984}

# 纵向扫描：一个 origin 对「同一台公网 IP」在多少个 <=1024 特权/常见端口上
# 依次尝试（nmap 式 1-1024 扫描）。计数时排除下面这批「正常应用真的会用」
# 的常见服务端口，避免把一台主机同时访问某 CDN 的 80/443/853 误判成扫描。
N_LOW_PORTS_SUSPICIOUS = 10
N_LOW_PORTS_MALICIOUS = 20
COMMON_SERVICE_PORTS = {
    20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587,
    853, 989, 990, 993, 995, 3478, 5222, 5223, 5228, 8080, 8443,
}

# P2P/BitTorrent 指纹端口。正常企业/消费应用几乎不会主动外连这些端口，
# 失败日志里出现它们通常是做种/连 tracker 未果——是 ToS 关注点，不是入侵。
TORRENT_PORTS = {6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 6969, 1337, 51413, 6771}
TORRENT_MIN_DISTINCT = 3

# 多端口横向扫描（2026-08-25 新增，端口无关）。
# 动机：横向轴只看 HIGH_RISK_PORTS 白名单，纵向轴只看 <=1024 端口，两者都覆盖不到
# 「拿一份自定义端口清单去横扫整段托管商网段」这种最常见的扫描器行为。实测 07-31~08-24
# 数据里，有 origin 在按 40~60 分钟周期对几段托管商网段反复扫 2375/2376/5601/6697/7001/8118/800-812/8881/9101 等端口，
# 旧引擎整台节点判「恶意 0 / 可疑 0 / 干净 12」——完全漏报。
#
# 判据不看具体端口是什么，只看**形状**：扫描器会拿同一份端口清单套用到很多台 IP 上，
# 所以「同一个端口在多个不相关 IP 上重复出现」+「同一台 IP 被这类端口打中好几个」
# 两个条件同时成立。这也是本轴不会误伤 P2P 的原因：BT 对端端口是随机的、不会在
# 多个对端之间复用，凑不出 scan_ports 集合。
MULTIPORT_PORT_MIN_IPS = 3    # 一个端口要在 >= 这么多个不同 IP 上出现，才算进「扫描端口」集合
MULTIPORT_MIN_PORTS = 3       # 单台目标 IP 被 >= 这么多个「扫描端口」打中，才算被多端口探测
MULTIPORT_SUSPICIOUS = 8      # 有 >= 这么多台 IP 被多端口探测 → 可疑
MULTIPORT_MALICIOUS = 20      # → 恶意
#
# 【以下三条是必须的降噪，别删】本轴初版只有上面 4 个参数，实跑 07-31~08-24 后发现，
# 在这个以代理业务为主的数据集里「一台 origin 连很多 IP 的很多非常规端口」这个形状
# 本身是二义的——它同时是扫描器的形状，也是代理/机场客户端的形状。实测被误框进来的
# 良性流量有两类：
#   A) 端口映射网关：每台网关 IP 各自独占一段**连号**端口（如 8531-8541、
#      8561-8573、8621-8630 各归一台网关），一个端口对应一个后端出口；
#   B) 机场订阅节点：端口不连号，但每个 (IP,端口) 连上百次、铺满十几小时，是持续关系。
# 试过而**无效**的判别量（都实测过，别再走一遍）：跨目标端口集的核心端口占比、
# 平均 pairwise Jaccard、目标 IP 的 /24 聚集度——真扫描与代理池在这三个量上完全重叠
# （例如某代理池的 Jaccard 0.329 落在真扫描的 0.297~0.392 区间内；某代理网关群全在
# 同一个 /24，比扫描器还集中）。
# 真正有效的是**端口语义**：扫描器打的是可利用服务（2375/2376/3389/4444/5601/6697/7001），
# 代理池打的是任意映射端口（8501-8700、20004-20129、30804-30845）。所以本轴虽然仍是
# 「端口无关」的形状判定，但要求端口集里至少有 MULTIPORT_MIN_HIGHRISK 个已知高危服务端口
# 作为语义锚点。加上这三条后，实测 9 个人工判读过的案例 100% 分开：4 个真扫描全部保留
# 且目标台数几乎无损（46/18/65/78），5 个代理池全部排除。
MULTIPORT_MAX_HITS = 5        # 单个 (IP,端口) 命中超过此值 → 持续关系而非探测，不计入
MULTIPORT_MAX_RUN = 5         # 单台 IP 的端口集里最长连号达到此值 → 端口映射网关，整台排除
MULTIPORT_MIN_HIGHRISK = 2    # 复用端口集里至少要有这么多个 HIGH_RISK_PORTS（语义锚点）


# ===================== v1.3.0 新增：四条「常见端口/高位端口」扫描轴 =====================
# 动机（2026-11-01~12-01 共 31 天全量归档的人工判读）：横向轴只看 HIGH_RISK_PORTS、纵向轴只看
# <=1024 端口、多端口轴又剔除 COMMON_SERVICE_PORTS，三者叠加后 80/443/993 等「常见服务端口」
# 上的扫描，以及只打高位端口的顺序端口扫描，对引擎完全不可见。下面四条轴各自针对一种已在
# 真实数据里确认的形状，且都用结构特征（/16、/24、连号）而不是单纯的「IP 数多」来判定——
# 在这个以代理业务为主的机队里，「连很多 IP 的 443」本身是常态（info 侧 443 端口单日扇出
# p90=149、p99=946），拿 IP 数当信号必然误杀。

def _is_reserved_v4(ip):
    """非公网 / 常被当作内网或 fake-ip 使用的网段。局域网发现流量（NetBIOS、LocalSend）漏进代理后
    会把 198.18.0.0/24、26.x（Radmin VPN）整段扫一遍，形状和 /24 横扫一模一样，必须先排除。"""
    a, b = (int(x) for x in ip.split(".")[:2])
    return (a in (0, 10, 26, 127) or a >= 224 or (a == 100 and 64 <= b <= 127)
            or (a == 172 and 16 <= b <= 47) or (a == 192 and b == 168)
            or (a == 198 and b in (18, 19)) or (a == 169 and b == 254))


def _ip_int(ip):
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


# Cloudflare 网段（静态表，保持脚本纯离线）。前 15 段取自 CF 官方公布的 IPv4 列表；
# 104.16.0.0/12 比官方的 104.16.0.0/13 + 104.24.0.0/14 多出 104.28~104.31——实测优选工具会把这四个
# /16 连同官方段一起按「每 /24 一个 IP」扫，只按官方列表会把占比算低（NGSH1 11-20 只剩 69%）。
# 【未核实】这四个 /16 的归属没有查证过，是按扫描形状与官方段连续这两点推断并入的。
# 仅用于给「网段抽样扫描」打标签/定级，不参与是否触发。
_CF_NETS = [(_ip_int(n), bits) for n, bits in (
    ("173.245.48.0", 20), ("103.21.244.0", 22), ("103.22.200.0", 22), ("103.31.4.0", 22),
    ("141.101.64.0", 18), ("108.162.192.0", 18), ("190.93.240.0", 20), ("188.114.96.0", 20),
    ("197.234.240.0", 22), ("198.41.128.0", 17), ("162.158.0.0", 15), ("104.16.0.0", 12),
    ("172.64.0.0", 13), ("131.0.72.0", 22),
)]


def _is_cloudflare(ip):
    v = _ip_int(ip)
    return any((v >> (32 - bits)) == (net >> (32 - bits)) for net, bits in _CF_NETS)


# 横向高危端口轴的两条目标过滤（v1.3.0，由对既有告警的逐条复核得出）。
#
# (1) 大厂**服务**网段不算扫描目标。实测端口 445 有两条误报：目标 64%~100% 是 Google / Cloudflare /
#     Fastly 的服务 IP——这些地址根本不提供 SMB，不可能是 SMB 蠕虫在挑的目标，更像 Windows 把网址当成
#     网络共享路径去试。互联网范围的真扫描偶尔也会扫到这些段，但只占零头，剔掉不影响其余目标达线。
#     【只收「服务」网段，不收「云主机」网段】34.x/35.x(GCP)、AWS EC2、Azure、Akamai/Linode 上跑的是
#     客户自己的主机，正是扫描者的目标，绝不能放进来。本表按公开资料凭记忆写成，未逐段核实。
_BIG_SERVICE_NETS = _CF_NETS + [(_ip_int(n), bits) for n, bits in (
    # Google 前端
    ("142.250.0.0", 15), ("172.217.0.0", 16), ("172.253.0.0", 16), ("74.125.0.0", 16),
    ("64.233.160.0", 19), ("108.177.0.0", 17), ("173.194.0.0", 16), ("216.58.192.0", 19),
    ("209.85.128.0", 17), ("192.178.0.0", 15),
    # Fastly
    ("151.101.0.0", 16), ("199.232.0.0", 16), ("146.75.0.0", 16),
    # Telegram（裸 IP、无 SNI 的典型）
    ("149.154.160.0", 20), ("91.108.4.0", 22), ("91.108.8.0", 22), ("91.108.12.0", 22),
    ("91.108.16.0", 22), ("91.108.20.0", 22), ("91.108.56.0", 22), ("91.105.192.0", 23),
    # Apple / Meta
    ("17.0.0.0", 8), ("157.240.0.0", 16), ("31.13.64.0", 18), ("57.144.0.0", 14),
    # 代码托管的 SSH 入口：git 走 SSH 会让端口 22 的目标数虚高。实测两条「SSH 扇出 8 台」的可疑告警，
    # 目标其实是 GitLab(172.65.251.78，在 Cloudflare 段内) + GitHub + Bitbucket。
    ("140.82.112.0", 20), ("192.30.252.0", 22), ("104.192.136.0", 21),
)]


def _is_big_service(ip):
    v = _ip_int(ip)
    return any((v >> (32 - bits)) == (net >> (32 - bits)) for net, bits in _BIG_SERVICE_NETS)


# (2) 当天被该 origin 连了 >= 这么多个不同端口的目标，不计入横向轴。这种目标要么是全端口扫描的
#     对象（由 vert / portseq 轴负责，在横向轴里再报一遍只是重复），要么是端口跳跃 / P2P 对端——
#     实测某 origin 对 10 台固定对端每天各连 3000~4000 个随机端口，37215 只是碰巧落在其中，
#     却被判成「华为路由器漏洞端口横向扫描」。既有 67 条 info 横向告警里有 7 条受此影响。
HORIZ_HEAVY_TARGET_PORTS = 100


# 「低命中」= 探测而非使用。扫描目标绝大多数只被连 1-2 次；持续关系会连几十上百次。
SCAN_LOWHIT_MAX = 3
SCAN_LOWHIT_SHARE = 0.9

# (a) 邮件端口撒网（邮箱撞库 / 群发）。按 **/16 去重**计数而不是按 IP：正常的多账号邮件客户端
# 连的是 Gmail/Outlook 等少数几家的 IP 池，IP 可以有几十个但 /16 只有十来个（实测良性上限 16）；
# 撞库工具连的是成百上千家互不相关的邮件服务器。实测某 origin 单日 993 端口 4577 台、
# 143 端口 2560 台、分布在 2778 个 /16，连续 9 天，旧引擎只给了「域名过散」INFO。
# 20~39 是灰区（实测 8 个 origin-day，含偶发的小规模 SMTP 探测），不报。
MAIL_PORTS = {25, 110, 143, 465, 587, 993, 995}
MAIL_SPRAY_SUSPICIOUS = 40     # 邮件端口目标覆盖 >= 这么多个 /16 → 可疑
MAIL_SPRAY_MALICIOUS = 150     # → 恶意

# (b) 网段抽样扫描：单一端口上，目标「每个 /24 只取一个 IP」且集中在少数 /16 内——这是按 CIDR
# 列表逐段抽样的扫描器指纹（CloudflareSpeedTest 类优选工具正是每 /24 随机取一个 IP）。实测命中的
# 10 个 origin-day 里，198.41.128.0/17 恰好 128 个 IP、141.101.64.0/18 恰好 64 个、各 /20 恰好
# 16 个——与网段内 /24 数精确相等，正常上网不可能产生。
# 目标 >= NETSAMPLE_CDN_SHARE 落在 Cloudflare 段 → 判 INFO（优选 IP，性质接近 P2P 标记：ToS 关注
# 而非攻击）；否则是对其它网段的同形状抽样扫描 → SUSPICIOUS。
# 【时间只进文案不进门槛】这类扫描 95% 的目标落在十几秒内，是很强的佐证；但单次命中的行没有
# 时间戳（上游只给 >=2 次命中的行打时间），而扫描恰恰大多是单次命中，拿时间当门槛会漏掉
# 整条（实测 MYCD1 11-05：1622 个目标里 1611 个无时间戳）。
NETSAMPLE_MIN_IPS = 150        # 单端口目标 IP 数下限
NETSAMPLE_MIN_U24 = 0.9        # /24 数 ÷ IP 数 >= 此值 ≈ 每个 /24 只取一个 IP
NETSAMPLE_MIN_IPS_PER_16 = 8   # IP 数 ÷ /16 数 >= 此值：很多 /24 挤在少数 /16 里 = 按网段枚举
NETSAMPLE_CDN_SHARE = 0.8      # 目标落在 Cloudflare 段的占比 >= 此值 → 标为优选 IP（INFO）

# (c) /24 整段横扫：同一端口、同一 /24 内打了 >= SWEEP_MIN_HOSTS 台且几乎都是低命中。
# 【门槛不能低于 ~120】Apple 的 17.248.x 单个 /24 正常访问就能到 117 台（iCloud），Akamai 的
# 23.50.131.0/24 到 110 台——但它们是反复访问（低命中占比 0~0.8），和「每台打一次」分得开。
# 150 + 低命中 0.9 两个条件叠加后，31 天只剩一例：某 origin 把一个 /24 的 254 台全扫
# 了 443 这一例。局域网发现端口与非公网段先行排除（见 _is_reserved_v4）。
SWEEP_MIN_HOSTS = 150
LAN_DISCOVERY_PORTS = {137, 138, 1900, 3702, 5353, 5355, 53317}

# (d) 单目标顺序端口扫描（不限 1024 以内）：同一台 IP 上出现 >= PORTSEQ_MIN_RUN 个**连号**端口、
# 且绝大多数只命中 1-2 次。纵向轴只数 <=1024 的端口，扫描者若从高位端口段扫起就整条漏报——
# 实测有四个节点上的 origin 同一天对同一个目标顺序扫高位端口（连号 1212/646/325/300），
# 旧引擎四条全判干净。
# 【为什么用「连号」而不是「端口总数」】单 IP 上几百上千个高位端口在本机队里大多是良性的：
# 轮换代理网关（单个目标 2356 个端口、连续 5 天）、端口跳跃/P2P（对固定 10 台
# 每天各 4000 个端口、连续 3 天，最长连号只有 1）。它们端口多但不连号，或连号但反复命中
# （实测连号 105~230，低命中占比仅 0.1~0.4）。连号 + 低命中两条同时成立的只有顺序扫描。
# README §5.8 里的端口映射网关连号只到十几个，离 200 很远。
PORTSEQ_MIN_RUN = 200
PORTSEQ_MALICIOUS_RUN = 1000
PORTSEQ_LOWHIT_SHARE = 0.8


# (e) 带宽变现 / 代理出口软件（proxyware）。与 mining 同类：对精确特征串清单做子串匹配。
# 这类软件把本机带宽卖给第三方当代理出口，**买家的流量会从这台机器的 IP 出去**。实测这正是本机队
# 邮箱撞库流量的来源：某 origin 在月初两周完全正常（日均约 100 个 IP、零邮件端口），
# 11-15 开始连 traffmonetizer 的当天邮件目标就到了 1100 个 /16，11-23 两者同时消失；另一台
# 另一账号的 origin 同样是同一天起开始撒网；另有两台在连 packetstream 的三天里
# 恰好各出现一次撒网。也就是说，扫描轴抓到的「攻击」可能不是客户本人发的，而是买家借道——
# 处置方式不同（禁的是这类软件），所以要单独成轴，并在同日的扫描类 finding 上加注。
# 【判定依据是「客户端端点」，不是品牌名】同一个品牌下，官网首页（任何人都可能点开看一眼）和
# 客户端程序才会连的端点是不同的主机名。实测 31 天里出现过的客户端端点见下表；只有连到这些端点
# 才算「这台机器在跑卖带宽软件」。服务条款禁止 → 直接判 MALICIOUS（2026-12 运营方明确要求）。
#   - 客户端端点**命中即判 MALICIOUS**，不设次数门槛、不分「运行中 / 零星」两档，也不要求人工复核
#     （2026-12 运营方明确要求：卖带宽的直接判恶意）。早先版本把当日 1~2 次的归为 SUSPICIOUS，已取消。
#   - 只碰过品牌官网/面板、没有碰任何客户端端点 → INFO（有人看过网站，不是在跑）
# 【实测校准】traffmonetizer 的 c1.* 心跳很低（某 origin 连续 11 天、每天最多 6 次），所以门槛不能高；
# packetstream / earn.fm / mysterium 一跑起来就是每天几百到几千次。
# 【清单只收卖方软件】iproyal、webshare、oxylabs 以及 dataimpulse 的官网 / 控制台是代理的**买方**服务，客户买代理
# 自用不违规，不在此列；'l-cdn'、'theta'、'streamr'、'salad'、'meson'、'wynd' 试过，
# 会撞上大量无关域名，别加回来。末尾三个（honeygain / pawns / repocket）在数据里**未出现过**，
# 端点名是按公开资料写的，未经实测。
# 【Grass / Gradient 已移除，不要加回来】2026-12 运营方判定误杀太大：它们是浏览器插件形态，装在终端用户的
# 浏览器里，多用户代理和共享网关上零星出现很正常；31 天里靠它们判恶意的有十几台，多数全天只有 1~4 次，
# 且 `prism-cf.grass.io` 是否客户端端点从未得到实物印证。曾用的特征串：director.getgrass.io、
# director.grass.io、prism-cf.grass.io、prism-canary-cf.grass.io、api.gradient.network。
# 【弱口令代理被扫 → 别人借道跑卖带宽】实测 2 个账号的 traffmonetizer / dataimpulse / wipter / 9hits 流量，
# 磁盘上找不到任何客户端：用户在实例里开了**弱口令的公网 SOCKS5**，被人扫到后当作上游代理，
# 在别处的设备上跑这些客户端，出口就成了本机队的 IP（两个账号同一天开始，即同一个人扫到了两个开放代理）。
# 日志里与本机自己装客户端完全一样，按运营方规则同样判恶意；处置上应让用户关掉或加固该代理。
PROXYWARE_CLIENT_ENDPOINTS = (
    ("traffmonetizer", "c1.traffmonetizer."), ("traffmonetizer", "blnc.traffmonetizer."),
    ("traffmonetizer", "data.traffmonetizer."),
    ("packetstream", "api.packetstream.io"),
    # DataImpulse 的供应端（卖方）客户端端点。注意它的官网 / 控制台（dataimpulse.com、app.、data.）是**买方**
    # 用的，不在此列。实测命中 c1.dataimpulse.net 的 9 台里 8 台同时在跑 packetstream / traffmonetizer /
    # earn.fm / wipter 等，并与它们同进同退，确认是卖带宽客户端。2026-12 运营方确认列入。
    ("dataimpulse", "c1.dataimpulse.net"),
    ("earn.fm", "socket-prod.earn.fm"), ("earn.fm", "socket-backup.earn.fm"),
    ("mysterium", "quality.mysterium.network"), ("mysterium", "location.mysterium.network"),
    ("mysterium", "discovery.mysterium.network"), ("mysterium", "transactor.mysterium.network"),
    ("mysterium", "trust.mysterium.network"), ("mysterium", "hermes"),
    ("earnapp", "client.earnapp.com"),
    # Bright Data SDK（EarnApp 及各种「嵌在 App 里把设备变成代理出口」的组件）。磁盘取证确证过一个改了名的
    # 进程实为 EarnApp，日志里表现为每天一次的 clientsdk 心跳（间隔几乎正好 24 小时），
    # 比只在注册时出现的 client.earnapp.com 可靠得多。早先因「也嵌在普通 App 里、共享网关上会零星出现」而
    # 排除；2026-12 运营方确认：嵌在 App 里同样是把出口卖给第三方，一并判恶意（共享网关因此会被带进来）。
    ("bright-sdk", "clientsdk.bright-sdk.com"), ("bright-sdk", "proxyjs.bright-sdk.com"),
    ("bright-sdk", "perr.bright-sdk.com"), ("bright-sdk", "brdtest.com"),
    ("bright-sdk", "clientsdk.luminati-china."), ("bright-sdk", "perr.luminati-china."),
    # 安装包下载地址（运营方 2026-12 要求列入）：实测只在一个确证跑 EarnApp 的账号的两台出口机上出现过，
    # 一台连主 CDN、一台连 BunnyCDN 上的备用地址。
    ("earnapp", "cdn.earnapp.com"), ("earnapp", "cdn-earnapp.b-cdn.net"),
    ("wipter", "device-tunnel.production.wipter"),
    # 9Hits（流量交换 / 刷访问量的客户端）。严格说不是卖带宽，但同样把本机 IP 交给第三方用来刷流量，
    # 运营方 2026-12 要求一并列入。实测只出现在两台被人当上游代理利用的机器上（见下方「弱口令代理被扫」说明）。
    ("9hits", "api.9hits.com"),
    ("honeygain", "api.honeygain.com"), ("pawns", "api.pawns.app"), ("repocket", "api.repocket."),
)
# 品牌特征串：用于识别「只访问过官网」（INFO），以及限定上面 'hermes' 这种短特征串的作用域。
PROXYWARE_BRAND_HINTS = (
    "traffmonetizer", "packetstream", "mysterium.network", "earn.fm", "earnapp", "honeygain",
    "pawns.app", "repocket", "peer2profit", "wipter", "c1.dataimpulse.net", "9hits.com", "bright-sdk.com", "brdtest.com", "luminati-china.",
)

# ---- Sentinel dVPN 节点（v1.3.0，磁盘取证确证后加入）----
# 另一种卖带宽：把机器注册成去中心化 VPN 的出口节点。实测进了连接日志的节点全月都在轮询下面这组地址，
# （运行方式常做伪装，磁盘上不一定好认，日志里的 RPC 轮询则很稳定）
# 每台每天约 600 次。地址取自节点配置文件 config.toml 的 RPC 列表，不是从日志反推的。
# 【为什么单独设量的门槛】这些是 Sentinel 链的公共 RPC，普通用户用 dVPN **客户端**时也会访问，命中即判会
# 误伤（节点是 7×24 轮询，约 600 次/天，客户端只是零星几次）。初版据此设了门槛；运营方要求命中即判恶意，
# 门槛已降为 1。
# 168.119.64.123:26657 是配置里唯一的裸 IP 端点（Tendermint RPC），proxyware 其它品牌都只有域名。
SENTINEL_RPC_DOMAINS = (
    "rpc.sentinel.co", "rpc-fast-1.sentinel.co", "rpc.sentineldao.com",
    "sentinel-rpc.publicnode.com", "rpc-sentinel.busurnode.com", "rpc.mathnodes.com",
    # 下面这个不在取证读到的 config.toml 里，但日志里与上面几个由同一批 origin 访问（8 个，2299 次），
    # 是同一家 RPC 提供方的全节点入口。
    "fullrpc-sentinel.busurnode.com",
    # 节点配置里查币价用的接口，按运营方要求纳入（31 天只出现过 5 次，影响可忽略）。
    "lcd.osmosis.zone",
    # 【Keplr 的两个接口已移除，不要加回来】rpc-sentinel.keplr.app / lcd-sentinel.keplr.app 是 Keplr 多链钱包
    # 自动轮询的接口：装了钱包就会访问，与是否跑节点、甚至是否用过这个 VPN 都无关。曾短暂纳入，实测把一个
    # 只是在用 OKX / Unisat / 币安钱包做链上操作的用户判成了恶意（该 origin 对节点 RPC 与 168.119.64.123
    # 一次都没碰过），并让一台共享网关多出十几天。2026-12 运营方确认移除。
)
# 按域名后缀匹配的相关域名（同样按运营方要求纳入）。实测几乎只出现在跑 Sentinel 节点的那个账号的机器上，
# 推测是基于 Sentinel 的某个 VPN 应用（买家连上节点后产生的流量），未经验证。
SENTINEL_RELATED_SUFFIXES = ("shield-way.com", "dvpnsdk.com", "byteconnect.io")
# 名字里带 sentinel 但完全无关、绝不能按子串匹配进来的：sentinel.openai.com（OpenAI 风控，258 个 origin）、
# sentinelone.com、sentinelapi.vivo.com.cn 等。所以上面全部是完整域名或明确后缀，不做「包含 sentinel」的匹配。
SENTINEL_RPC_IP_ENDPOINTS = {("168.119.64.123", 26657)}
SENTINEL_NODE_MIN_HITS = 1   # 运营方要求：命中即判恶意（初版为 100，并设有「少量 RPC → INFO」一档，已取消）



def _proxyware_class(host):
    """返回 (类别, 品牌)：类别为 'client'（客户端端点）/ 'site'（仅品牌官网）；无关域名返回 None。"""
    low = host.lower()
    if not any(b in low for b in PROXYWARE_BRAND_HINTS):
        return None
    for brand, ep in PROXYWARE_CLIENT_ENDPOINTS:
        if ep in low:
            return ("client", brand)
    for b in PROXYWARE_BRAND_HINTS:
        if b in low:
            return ("site", b.strip("."))
    return None


# (f) 按形状判定的 P2P。原 torrent 轴只认 6881-6889 等固定端口，而现代 BT / 网盘离线下载 / PCDN
# 的对端端口是随机高位端口。实测「单日 >=300 个只连 1-2 次的高位端口目标」共 162 个 origin-day，
# 固定端口法只标出 79 个（49%）；最大的一例单日 1.1 万个住宅 IP，同日有
# pikpak 离线下载与 BT tracker。判据：目标多 + **端口分散**（不同端口数也要多）。
# 端口分散这一条是为了排除「同一个应用端口连很多 IP」的 App 流量（实测 50008/50009 上 600 多个
# IP 但只有 6 个不同端口，是字节系的服务端口，不是 P2P）。
P2P_SHAPE_MIN_PORT = 10000
P2P_SHAPE_MIN_PEERS = 300
P2P_SHAPE_MIN_PORTS = 100

# 扫描类轴：命中 proxyware 的 origin 在这些轴上的 finding 会被加注「可能是借道流量」。
_SCAN_AXES = ("horiz", "vert", "multiport", "mail_spray", "netsample", "subnet_sweep", "portseq")


def annotate_proxyware(findings):
    """同一 origin 当日既有 proxyware 又有扫描类 finding 时，在后者的 reason 末尾加注。不改级别。"""
    pw = [f for f in findings if f["axis"] == "proxyware"]
    if not pw:
        return findings
    names = "、".join(sorted(pw[0]["key_set"]))
    for f in findings:
        if f["axis"] in _SCAN_AXES:
            f["reason"] += (f" 【注意】该 origin 当日同时有带宽变现/代理出口软件的流量从本机出去（{names}），"
                            f"上述流量很可能是该软件的买家借这台机器的出口发出的，而非客户本人操作（软件可能在本机，也可能在本机代理的下游用户那里）；"
                            f"处置上应先要求停用该软件。")
    return findings


def apply_cross_node(all_findings):
    """跨节点同目标关联（在 apply_cross_day 之后调用）。同一个公网 IP 被 >=2 个不同节点上的 origin
    做端口扫描（vert / portseq），实测三次都是同一个账号在多台机器上协同
    （一个账号的三台对两个目标先后扫描；另一账号的四台同一天扫同一目标）。引擎不知道账号，
    但一个冷门 IP 被两台互不相干的客户机在几天内各自全端口扫描，巧合的可能性很小。
    命中则加注，并把仍停在 SUSPICIOUS 的那几条升为 MALICIOUS。"""
    seen = defaultdict(set)   # target ip -> {(server, origin)}
    for (date, server, oip), flist in all_findings.items():
        for f in flist:
            if f["axis"] in ("vert", "portseq") and f.get("final_sev") in ("SUSPICIOUS", "MALICIOUS"):
                seen[f["target"]].add((server, oip))
    for (date, server, oip), flist in all_findings.items():
        for f in flist:
            if f["axis"] not in ("vert", "portseq") or f.get("final_sev") not in ("SUSPICIOUS", "MALICIOUS"):
                continue
            nodes = sorted({s for s, _o in seen[f["target"]]})
            if len(nodes) < 2:
                continue
            note = (f"跨节点同目标：{f['target']} 在已加载的日期内被 {len(nodes)} 个不同节点上的 origin"
                    f"（{', '.join(nodes)}）各自做过端口扫描——是多台机器协同扫描同一目标。")
            if f["final_sev"] == "SUSPICIOUS":
                f["final_sev"] = "MALICIOUS"
                note += "据此由可疑升级为恶意。"
            f["repeat_note"] = ((f.get("repeat_note") or "") + " " + note).strip()
    return all_findings


def _fmt_hms(s):
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def _burst_desc(dlist):
    """带时间戳的目的地里，90% 的首次命中落在多窄的窗口内。仅用于丰富 reason 文案。"""
    firsts = sorted(d.first_s for d in dlist if d.first_s is not None)
    if len(firsts) < 20:
        return ""
    k = int(len(firsts) * 0.9)
    width, start = min((firsts[i + k - 1] - firsts[i], firsts[i]) for i in range(len(firsts) - k + 1))
    return (f" 时间分布：{len(firsts)} 个带时间戳的目标里，90% 的首次命中集中在 {_fmt_hms(start)} 起的"
            f" {width} 秒内（单次命中的目标无时间戳，仅供参考，不参与判定）。")


def analyze_scan_shapes(dests):
    """v1.3.0 新增的四条扫描轴，warning / info 两个引擎共用同一份逻辑。只看公网 IPv4 目的地。"""
    findings = []
    v4 = [d for d in dests if is_ipv4(d.host) and not _is_reserved_v4(d.host)]
    by_port = defaultdict(list)
    by_ip = defaultdict(list)
    for d in v4:
        by_port[d.port].append(d)
        by_ip[d.host].append(d)

    # (e) 带宽变现 / 代理出口软件
    pw_client = defaultdict(int)   # 品牌 -> 客户端端点命中数
    pw_hosts = defaultdict(int)    # 具体主机名 -> 命中数（写进报告，方便复核）
    pw_site = defaultdict(int)
    sentinel_hits = 0
    sentinel_hosts = defaultdict(int)
    for d in dests:
        low_host = d.host.lower()
        if ((d.host, d.port) in SENTINEL_RPC_IP_ENDPOINTS or low_host in SENTINEL_RPC_DOMAINS
                or any(low_host == sfx or low_host.endswith("." + sfx) for sfx in SENTINEL_RELATED_SUFFIXES)):
            sentinel_hits += d.count
            sentinel_hosts[f"{low_host}:{d.port}"] += d.count
            continue
        if is_ipv4(d.host):
            continue
        cls = _proxyware_class(d.host)
        if cls is None:
            continue
        if cls[0] == "client":
            pw_client[cls[1]] += d.count
            pw_hosts[f"{d.host.lower()}:{d.port}"] += d.count
        else:
            pw_site[cls[1]] += d.count
    if sentinel_hits >= SENTINEL_NODE_MIN_HITS:
        pw_client["sentinel-dvpn"] += sentinel_hits
        for h, c in sentinel_hosts.items():
            pw_hosts[h] += c
    if pw_client:
        total_pw = sum(pw_client.values())
        listed = "、".join(f"{h}({c}次)" for h, c in sorted(pw_hosts.items(), key=lambda kv: -kv[1])[:6])
        findings.append({
            "axis": "proxyware", "port": None, "target": None,
            "key_set": frozenset(pw_client), "sev": "MALICIOUS",
            "kind": "threat",
            "detail": f"  带宽变现/代理出口软件: {listed}",
            "reason": (
                f"该 origin 当日连接了带宽变现 / 代理出口软件的**客户端端点**：{listed}，合计 {total_pw} 次。"
                f"这些端点只有客户端 / 节点程序会连（官网首页是另外的主机名），说明有这类程序的流量从这台机器出去，涉及"
                f"{'、'.join(sorted(pw_client))}。这类软件把带宽卖给第三方当代理出口，买家的流量——包括"
                f"撞库、扫描、刷量——会从这台机器的 IP 发出去，滥用投诉落在本机队头上。服务条款禁止，命中即判恶意。"
                f"（无论软件装在本机，还是本机在给别人当代理、由下游用户在跑，出口都是本机队的 IP，处置相同；"
                f"实测两种情况都出现过，日志里无法区分，也不需要区分。）"
            ),
        })
    elif pw_site:
        listed = "、".join(f"{h}({c}次)" for h, c in sorted(pw_site.items(), key=lambda kv: -kv[1]))
        findings.append({
            "axis": "proxyware_site", "port": None, "target": None,
            "key_set": frozenset(pw_site), "sev": "INFO", "kind": "threat",
            "detail": f"  带宽变现软件官网访问(信息级): {listed}",
            "reason": (
                f"该 origin 当日访问了带宽变现软件的品牌域名：{listed}，但**没有连任何客户端端点**——"
                f"是有人打开过官网/面板，不是这台机器在跑客户端。归为 INFO，仅留痕；"
                f"若后续出现客户端端点则会直接判恶意。"
            ),
        })

    # (f) 按形状判定的 P2P（端口随机分散的大量一次性对端）
    peers = [d for d in v4 if d.port >= P2P_SHAPE_MIN_PORT and d.count <= 2]
    if len(peers) >= P2P_SHAPE_MIN_PEERS:
        peer_ports = {d.port for d in peers}
        if len(peer_ports) >= P2P_SHAPE_MIN_PORTS:
            peer_ips = {d.host for d in peers}
            n16 = len({ip.rsplit(".", 2)[0] for ip in peer_ips})
            findings.append({
                "axis": "p2p_shape", "port": None, "target": None,
                "key_set": frozenset(["p2p_shape"]), "sev": "CLEAN", "kind": "torrent",
                "detail": (f"  P2P(按形状): {len(peer_ips)} 个对端 IP、{len(peer_ports)} 个不同的高位端口，"
                           f"各只连 1-2 次"),
                "reason": (
                    f"当日有 {len(peer_ips)} 个公网 IP（分布在 {n16} 个 /16）在 {len(peer_ports)} 个不同的高位端口"
                    f"（≥{P2P_SHAPE_MIN_PORT}）上各只被连接 1-2 次。对端多、端口随机分散、每个只碰一下，是 P2P"
                    f"（BT / 网盘离线下载 / PCDN）找对端的形状——固定端口法（6881-6889 等）看不到这类流量。"
                    f"属服务条款关注点，不是安全威胁；端口分散这一条已排除「同一应用端口连很多 IP」的 App 流量。"
                ),
            })

    # (a) 邮件端口撒网
    mail = [d for d in v4 if d.port in MAIL_PORTS]
    mail_16 = {d.host.rsplit(".", 2)[0] for d in mail}
    if len(mail_16) >= MAIL_SPRAY_SUSPICIOUS:
        mail_ips = {d.host for d in mail}
        per_port = defaultdict(set)
        for d in mail:
            per_port[d.port].add(d.host)
        ports_str = "、".join(f"{p} 端口 {len(s)} 台" for p, s in sorted(per_port.items(), key=lambda kv: -len(kv[1])))
        sev = "MALICIOUS" if len(mail_16) >= MAIL_SPRAY_MALICIOUS else "SUSPICIOUS"
        findings.append({
            "axis": "mail_spray", "port": None, "target": None,
            "key_set": frozenset(mail_16), "sev": sev, "kind": "threat",
            "detail": (f"  邮件端口撒网: {len(mail_ips)} 台邮件服务器，分布在 {len(mail_16)} 个 /16"
                       f"（{ports_str}）"),
            "reason": (
                f"该 origin 当日在邮件协议端口（SMTP/POP3/IMAP）上连接了 {len(mail_ips)} 台不同的公网主机，"
                f"分布在 {len(mail_16)} 个互不相关的 /16 网段（{ports_str}）。正常邮件客户端——哪怕挂了很多"
                f"账号——连的也只是少数几家邮件服务商的 IP 池，/16 数实测不超过 16 个；同时对上百家不相关的"
                f"邮件服务器发起连接，是邮箱撞库（credential stuffing）/ 批量验证 / 群发的典型形状。"
                f"按 /16 而非 IP 计数，是为了不把 Gmail/Outlook 这类大 IP 池误算成很多目标。"
            ),
        })

    # (b) 网段抽样扫描 / (c) /24 整段横扫 —— 都按端口逐个看
    for port, plist in sorted(by_port.items()):
        if port in LAN_DISCOVERY_PORTS:
            continue
        n = len(plist)
        if n >= NETSAMPLE_MIN_IPS:
            n24 = len({d.host.rsplit(".", 1)[0] for d in plist})
            n16 = len({d.host.rsplit(".", 2)[0] for d in plist})
            low = sum(1 for d in plist if d.count <= SCAN_LOWHIT_MAX) / n
            if (n24 / n >= NETSAMPLE_MIN_U24 and n / n16 >= NETSAMPLE_MIN_IPS_PER_16
                    and low >= SCAN_LOWHIT_SHARE):
                cf = sum(1 for d in plist if _is_cloudflare(d.host)) / n
                is_cdn = cf >= NETSAMPLE_CDN_SHARE
                shape = (f"端口 {port} 上 {n} 个公网 IP，分布在 {n24} 个 /24（几乎每个 /24 只取一个 IP）、"
                         f"却只落在 {n16} 个 /16 内，{low:.0%} 的目标只命中 1-{SCAN_LOWHIT_MAX} 次")
                if is_cdn:
                    findings.append({
                        "axis": "cdn_probe", "port": port, "target": None,
                        "key_set": frozenset(["cdn_probe"]), "sev": "INFO", "kind": "threat",
                        "detail": f"  Cloudflare 网段抽样探测(疑似优选 IP): {shape}，{cf:.0%} 落在 Cloudflare 段",
                        "reason": (
                            f"该 origin 当日{shape}，其中 {cf:.0%} 属于 Cloudflare 网段。「按 CIDR 列表逐个 /24 "
                            f"随机抽一个 IP 探测」是 CloudflareSpeedTest 类优选 IP 工具的固定做法，正常上网不会"
                            f"产生这种分布。意图通常是给自己的代理挑一个延迟低的 CF 入口，不是攻击，故归为 "
                            f"INFO（性质接近 P2P 标记）；但它确实是一次上千目标的批量探测，是否允许由服务条款决定。"
                            f"注意：本判定只能确认「对 CF 网段做了抽样探测」，用途是推断。" + _burst_desc(plist)
                        ),
                    })
                else:
                    findings.append({
                        "axis": "netsample", "port": port, "target": None,
                        "key_set": frozenset(d.host.rsplit(".", 2)[0] for d in plist),
                        "sev": "SUSPICIOUS", "kind": "threat",
                        "detail": f"  网段抽样扫描: {shape}",
                        "reason": (
                            f"该 origin 当日{shape}。「每个 /24 取一个 IP、逐段枚举少数几个大网段」是按 CIDR 列表"
                            f"做抽样扫描的指纹，正常访问的目标会按服务聚集而不是按网段均匀铺开。目标只有 {cf:.0%} "
                            f"在 Cloudflare 段，不是常见的优选 IP 行为，建议人工复核被扫的是谁的网段。"
                            + _burst_desc(plist)
                        ),
                    })
        by_24 = defaultdict(list)
        for d in plist:
            by_24[d.host.rsplit(".", 1)[0]].append(d)
        for net, hosts in sorted(by_24.items()):
            if len(hosts) < SWEEP_MIN_HOSTS:
                continue
            low = sum(1 for d in hosts if d.count <= SCAN_LOWHIT_MAX) / len(hosts)
            if low < SCAN_LOWHIT_SHARE:
                continue
            findings.append({
                "axis": "subnet_sweep", "port": port, "target": f"{net}.0/24",
                "key_set": frozenset([f"{net}.0/24"]), "sev": "SUSPICIOUS", "kind": "threat",
                "detail": f"  /24 整段横扫: {net}.0/24 内 {len(hosts)} 台主机的端口 {port}（{low:.0%} 只命中 1-{SCAN_LOWHIT_MAX} 次）",
                "reason": (
                    f"该 origin 当日对 {net}.0/24 这一个网段内的 {len(hosts)} 台主机（一个 /24 最多 254 台）"
                    f"逐个连接了端口 {port}，其中 {low:.0%} 只命中 1-{SCAN_LOWHIT_MAX} 次。把一个网段从头到尾挨个"
                    f"敲同一个端口是最朴素的横向扫描；大厂 CDN 的单个 /24 正常访问也能到一百来台（Apple iCloud "
                    f"实测 117 台），但那是反复访问、达不到这个低命中占比，且门槛已设在其上方。" + _burst_desc(hosts)
                ),
            })

    # (d) 单目标顺序端口扫描（不限 1024 以内）
    for ip, dlist in sorted(by_ip.items()):
        if len(dlist) < PORTSEQ_MIN_RUN:
            continue
        run = _longest_port_run({d.port for d in dlist})
        if run < PORTSEQ_MIN_RUN:
            continue
        low = sum(1 for d in dlist if d.count <= 2) / len(dlist)
        if low < PORTSEQ_LOWHIT_SHARE:
            continue
        ports = sorted(d.port for d in dlist)
        sev = "MALICIOUS" if run >= PORTSEQ_MALICIOUS_RUN else "SUSPICIOUS"
        findings.append({
            "axis": "portseq", "port": None, "target": ip,
            "key_set": frozenset([ip]), "sev": sev, "kind": "threat",
            "detail": (f"  单目标顺序端口扫描: {ip} 共 {len(dlist)} 个端口（{ports[0]}-{ports[-1]}），"
                       f"最长连号 {run} 个，{low:.0%} 只命中 1-2 次"),
            "reason": (
                f"该 origin 当日对单一公网 IP {ip} 连接了 {len(dlist)} 个不同端口（{ports[0]}-{ports[-1]}），"
                f"其中有一段 {run} 个**连续编号**的端口，且 {low:.0%} 的端口只命中 1-2 次。按端口号顺序挨个敲、"
                f"每个只试一下，是端口扫描器的行为；本轴不限 1024 以内，补的是纵向轴看不见的高位端口段。"
                f"已排除两类良性形状：端口多但不连号的（轮换代理网关、端口跳跃、P2P），以及连号但反复命中的"
                f"（端口映射网关上的持续会话）。" + _burst_desc(dlist)
            ),
        })

    return findings


def _longest_port_run(ports):
    """端口集里最长的连号长度。连号是端口映射网关的指纹（8531,8532,8533…），
    而扫描器的服务端口清单最长只到 2（2375/2376、5003/5004 这种成对出现）。"""
    ps = sorted(ports)
    if not ps:
        return 0
    best = cur = 1
    for a, b in zip(ps, ps[1:]):
        cur = cur + 1 if b == a + 1 else 1
        best = max(best, cur)
    return best

# 机队共享性抑制：某 (公网IP, 端口) 若在很多个不同节点上都出现，几乎必然是
# 批量部署的共享应用（Telegram/STEAM/STUN/监控探针等），不是针对性攻击。
FLEET_SHARED_MIN_SERVERS = 5

# OpenAI/ChatGPT 鉴权滥用（账号注册机/token 农场）检测：正常用户——哪怕是经代理/
# 中转访问、量很大的重度用户——鉴权域名（登录/刷新 token）次数相对其真实产品域名
# （实际聊天/调用 API）次数占比都很小，因为鉴权只是偶发动作。若某 origin 当天鉴权
# 域名次数很大、但产品域名次数趋近于 0，说明这台机器只在反复走登录/注册流程、
# 从未真正使用产品——是账号农场/注册机的典型指纹，而不是真实用户。按「总量比例」
# 判定（而非绝对次数），避免把访问量很大的正常代理/中转用户误判。
OPENAI_AUTH_DOMAINS = {"auth.openai.com", "auth0.openai.com", "external.auth.openai.com"}
OPENAI_USAGE_DOMAINS = {
    "chat.openai.com", "chatgpt.com", "api.openai.com", "platform.openai.com",
    "ios.chat.openai.com", "android.chat.openai.com", "sora.chatgpt.com", "ws.chatgpt.com",
}
# 2026-08-25 下调 300 → 150：07-31~08-24 全量实测，单日鉴权域名命中数的最大值只有 251，
# 门槛 300 已经高于整个总体的上限，等于这条轴被静默关闭——25 天 0 命中。
# 真正起判别作用的是下面的产品占比（≤5%），次数门槛只用来滤掉小样本；150 仍远超真人
# 偶尔登录/刷新的量级（绝大多数 origin 在个位数到几十次），同时把 250 次/天规模的
# 农场重新纳入视野。注：那个 251 次的 origin 产品域名命中近千次，占比远超 5%，不会被误判。
OPENAI_AUTH_MIN_HITS = 150      # 当日鉴权域名合计次数门槛
OPENAI_USAGE_MAX_RATIO = 0.05   # 产品域名次数占（鉴权+产品）总量的上限；超过此比例视为「有在正常使用」
# 跨天真实使用核实：若同一 (server, origin IP) 在前后 OPENAI_CROSSDAY_WINDOW_DAYS 天内的产品域名命中数
# >= 此值，说明这是个真实在用产品的用户，当天 0%/低产品占比更可能是「当天只刷新了
# token、没怎么聊天」，而不是从未用过产品的注册机——命中则把该轴判定降级为 WATCH。
# 取值远高于偶发噪音（个别 CDN/共享代理误蹭到 1-2 次产品域名），远低于真实 farm
# 案例（目前已确认的案例里，这些天从未出现过任何产品域名命中）。
OPENAI_CROSSDAY_USAGE_MIN = 50
# 【v1.3.0】跨天核实只看前后 OPENAI_CROSSDAY_WINDOW_DAYS 天，不再看「当月任意一天」。实测漏报：某 origin 月初
# 有过正常使用，之后连续 10 天每天七八百到三千多次鉴权、产品使用几乎为 0（典型注册机形状），却因月初那几天
# 的使用被整段降级为 WATCH。真实用户「偶尔一天只刷 token」时，前后几天总会有使用，窗口足以覆盖。
OPENAI_CROSSDAY_WINDOW_DAYS = 3
# OpenAI 的人机验证接口。注册 / 登录流程会大量访问它；正常使用中的重度用户几乎不碰（实测 1612 个日均产品
# 访问 >=500 的 origin-day，其访问量与产品访问量之比中位数为 0）。故计入鉴权侧，而不是产品侧。
OPENAI_SENTINEL_DOMAINS = {"sentinel.openai.com"}

# 域名目的地分布过散：本引擎其它轴都不对域名计数（避免误杀 REALITY/SNI 借用流量），
# 但「当天访问的不同域名多、且没有任何一个域名占主导」本身也是一种值得关注的模式——
# 可能是共享代理/中转节点在承载很多不同真实用户的流量，也可能是批量探测/DGA 式行为。
# 用当前 11 天全量数据校准：不同域名数中位数 7，p90≈251，p95≈539；这里取 p90 附近再
# 叠加「无域名占比超过10%」两个条件，只框住尾部真正离散的极端案例，避免误伤正常重度
# 用户（正常浏览哪怕挂了很多广告/统计域名，通常也有 1-2 个主域名占比明显更高）。
DOMAIN_SCATTER_MIN_DISTINCT = 300   # 当日不同域名目的地数门槛
DOMAIN_SCATTER_MAX_TOP_SHARE = 0.10  # 最大单域名次数占「全部域名次数」的上限

# 单域名连接风暴（2026-08-25 重写，取代原「域名并发异常」轴）。
#
# 【为什么推翻旧规则】旧规则用 count/distinct_secs（命中数 / 命中的不同秒数）当并发比值，
# 门槛 2.0。原始校准只用了 07-29/07-30 两天数据，结论「该比值从未超过 1.833」在
# 07-31~08-24 的数据上直接崩掉：info 侧 2166 条告警里绝大多数出自这条轴（其余所有轴
# 加起来才 321 条），命中的是 www.google.com / cp.cloudflare.com / apple.com /
# netflix.com / browser.events.data.microsoft.com 这类域名。
#
# 根因：count/distinct_secs 量的根本不是「突发」，而是「客户端每次事件同时开几条连接」。
#   - browser.events.data.microsoft.com: 316 次跨 22 小时、平均间隔 4.3 分钟 → 比值 2.14
#     （Windows 遥测周期重试，每次并发 2 条 = IPv4/IPv6 双栈），完全良性却被判可疑；
#   - oauthaccountmanager.googleapis.com: 88 次跨 1h40m、平均间隔 1.2 分钟 → 比值 5.50
#     （安卓多账号 token 刷新每轮同开 5-6 条），良性；
#   - 数据里比值大量精确等于 7.00（21/3、28/4、35/5、399/57…），正是浏览器每主机
#     6+1 条并发连接池的固定倍数——这是网络栈属性，不是行为属性。
# 该量对时间跨度完全不敏感：22 小时和 61 秒被一视同仁，所以拿它做威胁信号从根上不成立。
#
# 【新规则】改看**持续速率**，这才是真正区分「狂敲」和「正常并发」的量：
#   rate = count / (末次 - 首次)，即当日对该域名的平均每秒连接数。
#   - 某个人站点的子域名: 399 次挤在 61 秒内 → 6.5 次/秒，真·重试风暴 → 命中；
#   - browser.events.data.microsoft.com: 316/79930 ≈ 0.004 次/秒 → 不命中；
#   - translate.googleapis.com: 35 次/9 秒（打开一个网页而已）→ 被 MIN_HITS 挡掉；
#   - status.tdnsc.com / pby.es / derp7g.tailscale.com 这类 24h 保活（数万次）→
#     摊到全天不到 1 次/秒 → 不命中。
# 三个条件叠加后，正常浏览、遥测、保活、REALITY 心跳全部出局，只剩真正的
# 「短时间内对单一域名持续高频连接」——重试风暴 / 暴力破解 / 刷接口。
# 【v1.3.0 重新校准：2.0 次/秒 → 0.9，150 次 → 1000】上游节点 agent 在聚合时有一个去重：同一 origin 对
# 同一目的地（同协议、同级别）距上一次保留的命中不足 1 秒的会被丢弃（已向节点端代码确认）。所以报告里的
# 「次数」对每个目的地约封顶在 1 次/秒，速率几乎到不了 2.0——原门槛在现在的数据上等于把本轴关掉了：
# 2026-11 的 31 天里 0 命中，而上面当作典型的那个重试风暴域名，在新数据里单日失败了 43014 次、持续 12 小时、
# 速率 0.97，没被报出来。真实速率 >=1 次/秒的行为现在表现为「速率贴着 1.0」，故门槛改为 0.9。
# 次数下限同步提到 1000：贴着上限跑十几分钟的接口轮询很常见（实测某 origin 每天对一个行情 API 轮询
# 13 分钟、750 次、速率 0.92），那不是风暴。两个新门槛叠加后 31 天命中 2 条（warning 1、info 1）。
# 去重不是绝对的：偶尔能见到同一秒 5 次的行（原因未查明，疑似一台节点上有多个代理实例），不影响本门槛。
DOMAIN_STORM_MIN_HITS = 1000     # 当日对单一域名的连接次数下限
DOMAIN_STORM_MIN_RATE = 0.9      # 次/秒，count/(末次-首次) 的持续速率下限（上游约封顶在 1.0）
DOMAIN_STORM_MIN_SPAN_SEC = 20   # 时间跨度下限，排除「打开一个网页瞬间并发加载」

# 挖矿池域名（2026-08-25 新增）。与 openai_auth 同属「对精确域名清单判定」的例外轴——
# 域名对其它所有威胁轴仍然免疫，不影响 REALITY/SNI 豁免。
#
# 【必须区分「真在挖矿」和「只是打开了矿池官网」】本轴初版对任何命中都判 SUSPICIOUS 且
# 不设次数门槛，实跑后发现 23 条命中**全部**是 443 端口、1-8 次——即
# 矿池的**官网**（www.f2pool.com 之类），是有人用浏览器看了矿池页面（某 origin 几乎每天看一次，
# 像在看自己的矿池面板），
# 不是这台机器在挖矿。真正的挖矿是 stratum 端口上的持久连接，命中数成千上万。
# 所以按形状分两级：命中 stratum 端口、或量级达到持续会话 → SUSPICIOUS（真在挖）；
# 只在 80/443 上零星访问 → INFO（信息级，仅说明有人关注矿池，不构成威胁告警）。
MINING_STRATUM_PORTS = {3333, 4444, 5555, 7777, 8888, 9999, 14444, 45700, 3032, 1234}
MINING_SESSION_MIN_HITS = 50   # 单域名命中达到此量级 → 像持续矿工会话而非浏览网页
MINING_DOMAIN_HINTS = (
    "stratum", "nanopool", "minexmr", "supportxmr", "hashvault", "moneroocean",
    "2miners", "ethermine", "f2pool", "poolin", "viabtc", "herominers",
    "zergpool", "xmrpool", "nicehash", "unmineable", "miningpoolhub",
)

# 机队共享域名白名单：与 IP 版机队共享（FLEET_SHARED_MIN_SERVERS）同一思路，但域名的
# 长尾比 IP:port 长得多——用当前 87 台 server、11 天全量数据校准：不同域名出现的 server
# 数中位数只有 1，p95=4，但 max=85；用 >=15 台 server（约占机队 17%，远高于 p95 的噪声
# 线，抽样看过这个门槛附近全是 CDN/广告/SDK/大厂域名，没有可疑的）作为「肯定是机队级
# 通用基础设施」的门槛。只用于给「域名分布过散」轴降噪（从分母里剔除这些域名后再看
# 该 origin 是否还有大量『非机队共享』的独有域名），不影响 REALITY/SNI 豁免等其它逻辑。
FLEET_SHARED_DOMAIN_MIN_SERVERS = 15

# 跨天升/降级参数。当天目标里『新面孔』占比 <= NOVELTY_STABLE 视为稳定复现（降级
# WATCH）；连续 ESCALATE_STREAK_DAYS 天都是"持续换目标的可疑"则升级 MALICIOUS。
NOVELTY_STABLE = 0.5
ESCALATE_STREAK_DAYS = 3

# REALITY 借用 SNI 的握手目的地：这些是「域名」目的地，本引擎所有威胁轴只对
# 裸 IPv4 计数（见 is_ipv4 门控），域名天然不参与判定，因此 IDC 客户自建的
# REALITY 节点访问 visa.cn/qualcomm.cn 等大厂域名不会被误杀。此处仅用于在
# CLEAN 汇总里给出「疑似 REALITY 借用 SNI」的说明。
REALITY_SNI_HINTS = [
    "visa", "qualcomm", "toutiao", "apple.com", "icloud", "amd.com",
    "dell.com", "cisco", "microsoft", "gstatic", "cloudflare",
]

KNOWN_SERVICE_HINTS = [
    "google", "gstatic", "apple", "microsoft", "microsoftapp", "cloudflare",
    "telegram", "grammarly", "figma", "chatgpt", "feishu", "bing", "epicgames",
    "vscode", "openai", "amd.com", "tiktok", "youtube", "reddit", "icloud",
    "mapbox", "nvidia", "visa", "qualcomm", "toutiao", "ipify", "ip.sb",
]

SEV_ORDER = {"CLEAN": 0, "INFO": 1, "WATCH": 2, "SUSPICIOUS": 3, "MALICIOUS": 4}


def sev_max(a, b):
    return a if SEV_ORDER[a] >= SEV_ORDER[b] else b


def is_ipv4(host):
    m = IPV4_RE.match(host)
    if not m:
        return False
    return all(0 <= int(g) <= 255 for g in m.groups())


class Dest:
    __slots__ = ("host", "port", "count", "first_s", "last_s", "avg_sec", "distinct_secs")

    def __init__(self, host, port, count, first_s=None, last_s=None, avg_sec=None, distinct_secs=None):
        self.host = host
        self.port = port
        self.count = count
        self.first_s = first_s          # 当天首次命中，秒数（0-86399），无时间戳字段则为 None
        self.last_s = last_s            # 当天末次命中，秒数
        self.avg_sec = avg_sec          # 平均命中间隔，统一换算成秒
        self.distinct_secs = distinct_secs  # 有命中的不同秒数（判断是否多次命中压在同一秒）


class Origin:
    __slots__ = ("ip", "total", "dests", "excluded")

    def __init__(self, ip, total):
        self.ip = ip
        self.total = total
        self.dests = []
        self.excluded = None  # (host, port, count, pct)


def parse_file(path):
    origins = []
    current = None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.rstrip("\n")
            if not line.strip():
                continue
            if line.startswith("Connection Log Warning Report") or \
               line.startswith("All-time warning hits") or \
               line.startswith("Last-24h") or \
               line.startswith("Note:") or \
               line.startswith("Generated at:"):
                continue

            m_excl = EXCLUDED_RE.match(line)
            if m_excl and current is not None:
                host, port, count, pct = m_excl.groups()
                current.excluded = (host, int(port), int(count), float(pct))
                continue

            m_dest = DEST_RE.match(line)
            if m_dest and current is not None:
                host, port, count, first_t, last_t, avg_v, avg_u, secs = m_dest.groups()
                first_s = _hhmmss_to_sec(first_t) if first_t else None
                last_s = _hhmmss_to_sec(last_t) if last_t else None
                avg_sec = float(avg_v) * _AVG_UNIT_SEC[avg_u] if avg_v else None
                distinct_secs = int(secs) if secs else None
                current.dests.append(
                    Dest(host, int(port), int(count), first_s, last_s, avg_sec, distinct_secs))
                continue

            m_origin = ORIGIN_RE.match(line)
            if m_origin:
                ip, total = m_origin.groups()
                current = Origin(ip, int(total))
                origins.append(current)
                continue
    return origins


def effective_dests(origin):
    """检测用目的地列表：普通 dest + 被原报告当作高频噪音 [excluded] 的那条。
    excluded 目的地此前对所有威胁轴不可见——若被排除的正好是一片 telnet 洪水，
    整条就会漏判，所以这里把它也纳入『检测』（不改变 total 计数语义）。"""
    ds = list(origin.dests)
    if origin.excluded:
        host, port, count, _pct = origin.excluded
        ds.append(Dest(host, port, count))
    return ds


# ---- CC / HTTP 洪泛的两条佐证（v1.3.0）----
# domain_storm 只说明「对一个域名的连接贴着日志上限持续了很久」，它同时框住两种性质完全不同的东西：
#   · 探针 / 客户端连不上自己的面板，每秒重试一次（实测某个人 ServerStatus 状态页，
#     12 小时失败 43014 次）——无害；
#   · 对外的 CC 攻击（实测某 origin：先对一个 dstat 类流量计数站每秒一次打了 11 分钟，
#     随后对两个「惠民」域名及其源站 IP 持续打了 3 个多小时）。
# 区分二者的两个特征，命中任一即把 domain_storm 由 SUSPICIOUS 升为 MALICIOUS：
#   (1) 同一时间窗内还高频直连了 >= FLOOD_MIN_COTARGET_IPS 个 Web 端口上的**裸 IP**——同时打域名和它背后
#       的源站 IP 是绕过 CDN 压源站的做法，正常访问和探针重试都只有域名一个目标。
#       「同一时间窗」要求该 IP 的首末次命中都落在风暴窗口内（±FLOOD_WINDOW_SLACK_SEC）：全天都在连的
#       固定目标（延迟监控清单、连通性探测）首末时间铺满全天，不会被算进来。
#   (2) 当日访问了流量计数站（dstat 类，攻击者用来实时测量 / 展示发包能力）。
# 流量计数站本身也单独成轴 attack_meter：>= ATTACK_METER_MIN_HITS 判 SUSPICIOUS，更少为 INFO。
# 【条件 (1) 只在成功日志(info)里用，失败日志(warning)里必须关掉】失败日志里「很多目标在同一个窗口一起失败」反映的是
# 这台机器的出口断了，不是攻击：实测上面那个状态页重试的反例，断网的 12 小时里它平时一直在连的三个探测 IP
# 也一起失败、首末时间正好落在风暴窗口内，本条初版因此把它误升成了恶意。warning 引擎以
# use_cotargets=False 调用；条件 (2) 两个引擎都保留。
# 【样本量提醒】以上只有 1 个正样本（31 天里唯一命中 dstat 的 origin 就是它），门槛是按这一例和上面那个
# 反例定的，没有更多数据可校准。
FLOOD_WEB_PORTS = {80, 443, 8080, 8443}
FLOOD_MIN_COTARGET_IPS = 2
FLOOD_COTARGET_MIN_HITS = 50
FLOOD_WINDOW_SLACK_SEC = 120
ATTACK_METER_MIN_HITS = 50


def _is_attack_meter(host):
    """dstat 类流量计数站：某一级域名标签恰为 dstat，或以 dstatbot / dstat- 开头。
    刻意不做子串匹配——adstats.*、bdstatic.com、ldstatic.com 都含 'dstat'，是无关的正常域名。"""
    for label in host.lower().split("."):
        if label == "dstat" or label.startswith("dstatbot") or label.startswith("dstat-"):
            return True
    return False


def escalate_flood(findings, dests, use_cotargets=True):
    """在 analyze_origin 末尾调用：加 attack_meter 轴，并按上面两条佐证升级 domain_storm。"""
    meter = defaultdict(int)
    for d in dests:
        if not is_ipv4(d.host) and _is_attack_meter(d.host):
            meter[d.host.lower()] += d.count
    if meter:
        total = sum(meter.values())
        listed = "、".join(f"{h}({c}次)" for h, c in sorted(meter.items(), key=lambda kv: -kv[1]))
        heavy = total >= ATTACK_METER_MIN_HITS
        findings.append({
            "axis": "attack_meter", "port": None, "target": None,
            "key_set": frozenset(meter), "sev": "SUSPICIOUS" if heavy else "INFO", "kind": "threat",
            "detail": f"  流量计数站(dstat 类): {listed}",
            "reason": (
                f"该 origin 当日连接了流量计数站：{listed}。这类站点实时显示自己收到的请求量，"
                f"攻击者用它来测量和展示发包能力（先打计数站看数字，再转向真实目标）。"
                + (f"当日 {total} 次已不是打开看一眼的量级，建议结合同日的高频目标一并复核。" if heavy else
                   f"当日只有 {total} 次，更像是打开过页面，仅留痕。")
            ),
        })
    for f in findings:
        if f["axis"] != "domain_storm" or f["sev"] != "SUSPICIOUS":
            continue
        storm = next((d for d in dests if d.host == f["target"] and d.first_s is not None
                      and d.count >= DOMAIN_STORM_MIN_HITS), None)
        if storm is None:
            continue
        lo, hi = storm.first_s - FLOOD_WINDOW_SLACK_SEC, storm.last_s + FLOOD_WINDOW_SLACK_SEC
        co = sorted({d.host for d in dests
                     if is_ipv4(d.host) and d.port in FLOOD_WEB_PORTS and d.first_s is not None
                     and d.count >= FLOOD_COTARGET_MIN_HITS and lo <= d.first_s and d.last_s <= hi})
        why = []
        if use_cotargets and len(co) >= FLOOD_MIN_COTARGET_IPS:
            why.append(f"同一时间窗内还高频直连了 {len(co)} 个 Web 端口上的裸 IP（{', '.join(co[:4])}"
                       f"{' 等' if len(co) > 4 else ''}），是同时打域名和源站 IP、绕过 CDN 压源站的做法")
        if meter:
            why.append("当日还连接了流量计数站（dstat 类）")
        if why:
            f["sev"] = "MALICIOUS"
            f["detail"] += "；" + "；".join(w.split("，")[0] for w in why)
            f["reason"] += (" 【升级为恶意】" + "；".join(why) + "。探针或客户端的重试风暴只会有域名一个目标，"
                            "不会出现这两种情况——这是对外 CC / HTTP 洪泛的形状。注意上游对同一目的地约每秒只记 1 次，"
                            "真实请求速率只会比这里显示的更高。")
    return findings


def analyze_origin(origin, fleet_shared_domains=frozenset(), fleet_shared=frozenset()):
    """返回 findings 列表；每个 finding 是一个 dict，尚未做跨天/机队调整。
    finding: {axis, port, target, key_set(frozenset,用于跨天Jaccard), sev,
              detail, reason, kind('threat'|'torrent')}"""
    dests = effective_dests(origin)
    by_port = defaultdict(list)
    by_ip = defaultdict(list)
    for d in dests:
        if is_ipv4(d.host):
            by_port[d.port].append(d)
            by_ip[d.host].append(d)

    findings = []

    # --- 轴 1：横向高危端口扫描 ---
    for port, plist in sorted(by_port.items()):
        if port not in HIGH_RISK_PORTS:
            continue
        if port in SHAREABLE_HIGH_RISK_PORTS:
            # 这些端口有正当的多客户共用用途，剔除机队共用的目的地后再看规模
            plist = [d for d in plist if (d.host, port) not in fleet_shared]
        # v1.3.0：剔除大厂服务网段与「当天被连了海量端口」的目标（理由见两个常量处）
        plist = [d for d in plist
                 if len(by_ip[d.host]) < HORIZ_HEAVY_TARGET_PORTS and not _is_big_service(d.host)]
        if not plist:
            continue
        n_ips = len(plist)
        counts = [d.count for d in plist]
        total_hits = sum(counts)
        mean = statistics.fmean(counts)
        stdev = statistics.pstdev(counts) if n_ips > 1 else 0.0
        cv = (stdev / mean) if mean else 0.0
        lo, hi = min(counts), max(counts)
        is_telnet = port in TELNET_PORTS
        label = "telnet" if is_telnet else "高危"
        susp_min, mal_min = PORT_THRESHOLDS.get(port, (N_MIN_SUSPICIOUS, N_MIN_MALICIOUS))

        sev = None
        if n_ips >= mal_min:
            sev = "MALICIOUS"
            reason = (
                f"该 origin 当日在端口 {port}（{label}）上对 {n_ips} 个互不相关的公网 IP 发起过连接"
                f"（单 IP 失败次数 {lo}-{hi}，均值≈{mean:.0f}，变异系数 {cv:.2f}）。一台正常 LAN 客户端"
                f"没有理由在 24 小时内对这么多互不相关的随机公网主机发起 {label} 连接——无论次数是否均匀，"
                f"仅凭如此大规模的不同目标数量本身，就是自动化扫描 / Mirai 类僵尸网络探测的典型特征。"
            )
        elif n_ips >= susp_min:
            sev = "SUSPICIOUS"
            reason = (
                f"该 origin 当日在端口 {port}（{label}）上对 {n_ips} 个互不相关的公网 IP 发起过连接"
                f"（单 IP 失败次数 {lo}-{hi}，均值≈{mean:.0f}，变异系数 {cv:.2f}）。规模未达到 "
                f"{mal_min} 个 IP 的恶意判定线，但该端口正常应极少出现，此处对多个不相关公网主机"
                f"发起连接已明显异常，建议人工复核。"
            )
        if sev:
            findings.append({
                "axis": "horiz", "port": port, "target": None,
                "key_set": frozenset(d.host for d in plist),
                "sev": sev, "kind": "threat",
                "detail": (f"  端口 {port}: {n_ips} 个不同公网 IP，单 IP 次数 {lo}-{hi}"
                           f"（均值 {mean:.1f}，CV {cv:.2f}，该端口合计 {total_hits} 次）"),
                "reason": reason,
            })

    # --- 轴 2：纵向单目标端口扫描 ---
    for ip, dlist in sorted(by_ip.items()):
        ports_sorted = sorted(d.port for d in dlist)
        low_ports = [p for p in ports_sorted if p <= 1024 and p not in COMMON_SERVICE_PORTS]
        n_low = len(low_ports)
        n_ports = len(dlist)
        counts = [d.count for d in dlist]
        mean = statistics.fmean(counts)
        lo, hi = min(counts), max(counts)

        sev = None
        if n_low >= N_LOW_PORTS_MALICIOUS:
            sev = "MALICIOUS"
            reason = (
                f"该 origin 当日对单一公网 IP {ip} 在 {n_low} 个 1024 以内的常见/特权端口"
                f"（{low_ports[0]}-{low_ports[-1]}，已剔除 80/443/53 等正常服务端口）上依次发起连接，"
                f"单端口失败次数 {lo}-{hi}（均值≈{mean:.1f}），该 IP 共涉及 {n_ports} 个端口。"
                f"正常客户端不会对同一主机顺序敲这么多特权端口——典型单目标端口扫描（nmap 式）。"
            )
        elif n_low >= N_LOW_PORTS_SUSPICIOUS:
            sev = "SUSPICIOUS"
            reason = (
                f"该 origin 当日对单一公网 IP {ip} 在 {n_low} 个 1024 以内端口上依次发起连接"
                f"（{low_ports[0]}-{low_ports[-1]}，已剔除常见服务端口，单端口失败 {lo}-{hi}）。"
                f"未达 {N_LOW_PORTS_MALICIOUS} 个低位端口的恶意线，但已明显异于正常访问，建议人工复核。"
            )
        if sev:
            findings.append({
                "axis": "vert", "port": None, "target": ip,
                "key_set": frozenset(low_ports),
                "sev": sev, "kind": "threat",
                "detail": (f"  目标 IP {ip}: 命中 {n_low} 个 1024 以内非常见端口"
                           f"（{low_ports[0]}-{low_ports[-1]}），该 IP 共 {n_ports} 个端口，"
                           f"单端口次数 {lo}-{hi}（均值 {mean:.1f}）— 疑似单目标端口扫描"),
                "reason": reason,
            })

    # --- 轴 7：多端口横向扫描（端口无关）---
    # 先找出「被复用的端口」：在 >=MULTIPORT_PORT_MIN_IPS 个不同 IP 上都出现过的端口。
    # 常见服务端口（80/443/53…）和 BT 端口不参与，前者是正常访问、后者是随机对端端口。
    # 同时剔除「机队共享」的 (IP, 端口)——出现在 >=FLEET_SHARED_MIN_SERVERS 个节点上的
    # 目的地是批量部署的共享应用（Telegram/STUN/监控探针等），不是扫描目标。
    # 注意 build_fleet_index 本来就不把高危端口计入 fleet_shared，所以攻击目标撞车不会被豁免。
    port_ips = defaultdict(set)
    for d in dests:
        if (is_ipv4(d.host) and d.port not in COMMON_SERVICE_PORTS
                and d.port not in TORRENT_PORTS and (d.host, d.port) not in fleet_shared
                and d.count <= MULTIPORT_MAX_HITS):
            port_ips[d.port].add(d.host)
    scan_ports = {p for p, ips in port_ips.items() if len(ips) >= MULTIPORT_PORT_MIN_IPS}
    multi_hosts = {}
    # 语义锚点：端口集里没有足够的已知高危服务端口 → 不是在探服务，是代理/端口映射，整条不成立。
    if len(scan_ports & HIGH_RISK_PORTS) >= MULTIPORT_MIN_HIGHRISK:
        for ip, dlist in by_ip.items():
            hit_ports = {d.port for d in dlist
                         if d.port in scan_ports and (ip, d.port) not in fleet_shared
                         and d.count <= MULTIPORT_MAX_HITS}
            if len(hit_ports) < MULTIPORT_MIN_PORTS:
                continue
            if _longest_port_run(hit_ports) >= MULTIPORT_MAX_RUN:
                continue      # 连号端口块 = 端口映射网关，不是扫描目标
            if not (hit_ports & HIGH_RISK_PORTS):
                continue      # 这台目标身上没有任何高危服务端口 → 不是在探它的服务
            multi_hosts[ip] = hit_ports
    if len(multi_hosts) >= MULTIPORT_SUSPICIOUS:
        n_hosts = len(multi_hosts)
        ports_sample = sorted(scan_ports)[:12]
        ports_str = ", ".join(str(p) for p in ports_sample)
        if len(scan_ports) > len(ports_sample):
            ports_str += f" …（共 {len(scan_ports)} 个）"
        hr = sorted(scan_ports & HIGH_RISK_PORTS)
        hr_str = ", ".join(str(p) for p in hr[:8])
        sev = "MALICIOUS" if n_hosts >= MULTIPORT_MALICIOUS else "SUSPICIOUS"
        tail = (
            "规模已达恶意判定线。" if sev == "MALICIOUS"
            else f"未达 {MULTIPORT_MALICIOUS} 台的恶意线，但形状已明确是扫描，建议人工复核。"
        )
        findings.append({
            "axis": "multiport", "port": None, "target": None,
            "key_set": frozenset(multi_hosts),
            "sev": sev, "kind": "threat",
            "detail": (f"  多端口横向扫描: {n_hosts} 台公网 IP 各被 >={MULTIPORT_MIN_PORTS} 个"
                       f"复用端口打中（复用端口: {ports_str}）"),
            "reason": (
                f"该 origin 当日对 {n_hosts} 台互不相关的公网 IP 各自敲了至少 {MULTIPORT_MIN_PORTS} 个"
                f"端口，且这些端口在多台目标之间**重复复用**（{ports_str}），其中包含已知高危服务端口"
                f"{hr_str}。这是「拿一份固定端口清单横扫一批主机、逐个试可利用服务」的扫描器指纹："
                f"正常客户端对一台远端主机通常只用 1-2 个端口，更不会把同一份非常规端口清单套用到"
                f"几十台不相关主机上。判定已排除三类良性形状：单个目的地命中超过 {MULTIPORT_MAX_HITS} 次的"
                f"（持续关系而非探测）、端口集是连号块的（每端口映射一个后端出口的代理网关）、"
                f"以及端口集里凑不出 {MULTIPORT_MIN_HIGHRISK} 个高危服务端口的（机场/代理订阅用的是任意"
                f"映射端口，不是可利用服务）。P2P 也不会触发，因为 BT 对端端口随机、不在对端之间复用。{tail}"
            ),
        })

    # --- v1.3.0：常见端口 / 高位端口上的四条扫描轴（见 analyze_scan_shapes）---
    findings.extend(analyze_scan_shapes(dests))
    annotate_proxyware(findings)

    # --- 轴 3：P2P/BitTorrent（ToS 关注，非安全威胁）---
    bt_ips = set()
    for port in TORRENT_PORTS:
        for d in by_port.get(port, []):
            bt_ips.add(d.host)
    if len(bt_ips) >= TORRENT_MIN_DISTINCT:
        findings.append({
            "axis": "torrent", "port": None, "target": None,
            "key_set": frozenset(bt_ips),
            "sev": "CLEAN", "kind": "torrent",
            "detail": f"  P2P/BT: 命中 {len(bt_ips)} 个不同 IP 在 BT 特征端口上的失败连接",
            "reason": (
                f"命中 {len(bt_ips)} 个不同 IP 在 BitTorrent 协议特征端口"
                f"（6881-6889/6969/1337/51413 等）上的连接（失败）。这些端口几乎无非 P2P 应用会主动使用，"
                f"属种子下载/做种行为，建议核实是否符合主机/VPS 服务条款。"
            ),
        })

    # --- 轴 4：OpenAI/ChatGPT 鉴权滥用（注册机/账号农场）---
    auth_hits = sum(d.count for d in dests if d.host in OPENAI_AUTH_DOMAINS or d.host in OPENAI_SENTINEL_DOMAINS)
    usage_hits = sum(d.count for d in dests if d.host in OPENAI_USAGE_DOMAINS)
    if auth_hits >= OPENAI_AUTH_MIN_HITS:
        ratio = usage_hits / (auth_hits + usage_hits) if (auth_hits + usage_hits) else 0.0
        if ratio <= OPENAI_USAGE_MAX_RATIO:
            reason = (
                f"该 origin 当日对 OpenAI/ChatGPT 鉴权域名（auth.openai.com 等）发起 {auth_hits} 次连接，"
                f"同期对实际聊天/API 域名（chat.openai.com/api.openai.com 等）的访问量仅 {usage_hits} 次"
                f"（产品占比 {ratio:.1%}）。正常用户即使经代理/中转访问量很大，鉴权流量也应远小于实际"
                f"产品使用量——只反复走鉴权流程、几乎不用产品本身，是账号注册机/token 农场的典型特征。"
                f"本判定基于当日总连接数比例（日志无请求路径），建议人工核实。"
            )
            timing = _timing_desc(dests, OPENAI_AUTH_DOMAINS)
            if timing:
                reason += f" {timing}"
            findings.append({
                "axis": "openai_auth", "port": None, "target": None,
                "key_set": frozenset(["openai_auth"]),
                "sev": "SUSPICIOUS", "kind": "threat",
                "detail": (f"  OpenAI/ChatGPT 鉴权域名 {auth_hits} 次 vs 产品域名(chat/api) {usage_hits} 次"
                           f"（产品占比 {ratio:.1%}）"),
                "reason": reason,
            })

    # --- 轴 5：域名目的地分布过散 ---
    # 先剔除机队共享域名（CDN/广告/SDK/大厂等全机队通用基础设施），只统计该 origin
    # 「非共享、自己独有」的域名分布——这样才不会把每台机器都会碰到的通用噪音也算进散度。
    domain_counts = defaultdict(int)
    for d in dests:
        if not is_ipv4(d.host) and d.host not in fleet_shared_domains:
            domain_counts[d.host] += d.count
    if domain_counts:
        n_domains = len(domain_counts)
        total_domain_hits = sum(domain_counts.values())
        top_host, top_count = max(domain_counts.items(), key=lambda kv: kv[1])
        top_share = top_count / total_domain_hits if total_domain_hits else 0.0
        if n_domains >= DOMAIN_SCATTER_MIN_DISTINCT and top_share <= DOMAIN_SCATTER_MAX_TOP_SHARE:
            findings.append({
                "axis": "domain_scatter", "port": None, "target": None,
                "key_set": frozenset(["domain_scatter"]),
                "sev": "INFO", "kind": "threat",
                "detail": (f"  域名目的地分布很散(已剔除机队共享域名): {n_domains} 个不同域名，"
                           f"最大单域名占比 {top_share:.1%}（{top_host}），域名合计 {total_domain_hits} 次"),
                "reason": (
                    f"剔除机队共享域名（在 >={FLEET_SHARED_DOMAIN_MIN_SERVERS} 台节点上都出现过的通用"
                    f"CDN/广告/大厂域名）后，该 origin 当日仍访问了 {n_domains} 个自己独有的不同域名，"
                    f"没有任何单一域名占比超过 {DOMAIN_SCATTER_MAX_TOP_SHARE:.0%}"
                    f"（最大的是 {top_host}，占 {top_share:.1%}）。本引擎其它轴都不对域名计数（避免"
                    f"误杀 REALITY/SNI 借用流量），但这种「域名很多、没有主导目标、还都不是机队通用"
                    f"基础设施」的分布本身也值得关注——可能是共享代理/中转在承载很多不同真实用户的"
                    f"流量（良性），也可能是批量探测/自动化访问大量域名。暂归为 INFO（信息级，"
                    f"比 WATCH 更低，单独成栏），不计入威胁告警，建议留意是否持续。"
                ),
            })

    # --- 轴 6：单域名连接风暴（取代原「域名并发异常」，见常量处的推翻理由）---
    for d in dests:
        if is_ipv4(d.host) or d.first_s is None or d.count < DOMAIN_STORM_MIN_HITS:
            continue
        span = d.last_s - d.first_s
        if span < DOMAIN_STORM_MIN_SPAN_SEC:
            continue
        rate = d.count / span
        if rate >= DOMAIN_STORM_MIN_RATE:
            findings.append({
                "axis": "domain_storm", "port": None, "target": d.host,
                "key_set": frozenset([d.host]),
                "sev": "SUSPICIOUS", "kind": "threat",
                "detail": (f"  单域名连接风暴: {d.host} 当日 {d.count} 次连接压缩在 {span} 秒内"
                           f"（持续 {rate:.1f} 次/秒）"),
                "reason": (
                    f"该 origin 当日对域名 {d.host} 发起 {d.count} 次连接，全部压缩在 {span} 秒的窗口内，"
                    f"持续速率 {rate:.1f} 次/秒。判据是**速率**而不是并发度：正常浏览器每主机会同时开"
                    f"6-7 条连接、双栈客户端每次事件开 2 条，这些「并发」本身完全良性，所以本轴不看"
                    f"并发比值（旧规则正是栽在这里，把 Windows 遥测、安卓 token 刷新、网页广告加载"
                    f"全判成了可疑）。真正异常的是把成百上千次连接持续砸向同一个域名——遥测/保活/"
                    f"REALITY 心跳摊到全天不足 1 次/秒，正常网页加载总量又达不到 {DOMAIN_STORM_MIN_HITS} 次，"
                    f"能同时越过这三道门槛的只有重试风暴、暴力破解或刷接口。这是域名目的地在本引擎里"
                    f"参与判定的两个例外之一（另一个是挖矿池域名），不影响 REALITY/SNI 域名豁免的整体设计。"
                ),
            })

    # --- 轴 8：挖矿池域名（域名清单式判定，与 openai_auth 同类）---
    mining_hits = {}
    mining_session = False
    for d in dests:
        if is_ipv4(d.host):
            continue
        low = d.host.lower()
        for hint in MINING_DOMAIN_HINTS:
            if hint in low:
                mining_hits[d.host] = mining_hits.get(d.host, 0) + d.count
                if d.port in MINING_STRATUM_PORTS or d.count >= MINING_SESSION_MIN_HITS:
                    mining_session = True
                break
    if mining_hits:
        listed = ", ".join(f"{h}({c}次)" for h, c in
                           sorted(mining_hits.items(), key=lambda kv: -kv[1])[:6])
        if mining_session:
            findings.append({
                "axis": "mining", "port": None, "target": None,
                "key_set": frozenset(mining_hits),
                "sev": "SUSPICIOUS", "kind": "threat",
                "detail": f"  挖矿会话: 命中 {len(mining_hits)} 个矿池域名（{listed}）",
                "reason": (
                    f"该 origin 当日连接了已知加密货币矿池域名：{listed}，且命中落在 stratum 挖矿端口上"
                    f"或量级已达持续会话（≥{MINING_SESSION_MIN_HITS} 次）——这是**这台机器本身在挖矿**的"
                    f"形状，而不是有人打开了矿池网页。可能是主机被植入挖矿木马，也可能是客户自行挖矿"
                    f"（多数 IDC 服务条款禁止）。域名目的地对本引擎其它威胁轴仍然免疫，本轴与 openai_auth"
                    f"一样只对精确域名清单判定，不影响 REALITY/SNI 豁免。"
                ),
            })
        else:
            findings.append({
                "axis": "mining_web", "port": None, "target": None,
                "key_set": frozenset(mining_hits),
                "sev": "INFO", "kind": "threat",
                "detail": f"  矿池网站访问: {len(mining_hits)} 个矿池域名（{listed}）",
                "reason": (
                    f"该 origin 当日访问了矿池相关域名：{listed}，但**只在 80/443 上、量级很小**，"
                    f"没有落在 stratum 挖矿端口、也达不到持续会话的量级（≥{MINING_SESSION_MIN_HITS} 次）。"
                    f"这是「有人用浏览器看了矿池网站/自己的矿池面板」的形状，不是这台机器在挖矿——"
                    f"真正挖矿是 stratum 端口上的持久连接、命中数成千上万。故归为 INFO（信息级），"
                    f"不计入威胁告警；若同一 origin 后续出现 stratum 端口连接则会升级为可疑。"
                ),
            })

    escalate_flood(findings, dests, use_cotargets=False)   # 失败日志：同窗口一起失败=断网，见常量处
    return findings


# ---------------- 跨天 & 机队级上下文 ----------------

def jaccard(a, b):
    if not a and not b:
        return 1.0
    u = len(a | b)
    return len(a & b) / u if u else 0.0


def build_fleet_index(days):
    """days: list of (date, {server: [Origin,...]}). 返回:
    fleet_shared: set of (host, port) 出现在 >=FLEET_SHARED_MIN_SERVERS 个不同节点
                  的非高危目的地（跨所有天取并集）。
    fleet_shared_domains: set of 域名，出现在 >=FLEET_SHARED_DOMAIN_MIN_SERVERS 个不同
                  节点的域名目的地（跨所有天取并集）——同一思路，域名版。"""
    dp_servers = defaultdict(set)  # (host,port) -> set(server)
    domain_servers = defaultdict(set)  # host(域名) -> set(server)
    for _date, per_server in days:
        for server, origins in per_server.items():
            for o in origins:
                for d in effective_dests(o):
                    if is_ipv4(d.host):
                        # 高危端口原则上不进共享索引；但 SHAREABLE_HIGH_RISK_PORTS 例外
                        # （见该常量注释：这些端口有正当的多客户共用用途）。
                        if (d.port not in HIGH_RISK_PORTS
                                or d.port in SHAREABLE_HIGH_RISK_PORTS):
                            dp_servers[(d.host, d.port)].add(server)
                    else:
                        domain_servers[d.host].add(server)
    fleet_shared = {k for k, ss in dp_servers.items() if len(ss) >= FLEET_SHARED_MIN_SERVERS}
    fleet_shared_domains = {h for h, ss in domain_servers.items() if len(ss) >= FLEET_SHARED_DOMAIN_MIN_SERVERS}
    return fleet_shared, dp_servers, fleet_shared_domains, domain_servers


def _novelty(tgt, pool):
    """当天目标里『新面孔』的占比（不在 pool 中的比例）。0=全是老目标。"""
    tgt = set(tgt)
    if not tgt:
        return 0.0
    return len(tgt - set(pool)) / len(tgt)


def apply_cross_day(all_findings, all_dates, usage_by_day=None):
    """跨天关联，逐天沿时间线判定，注入 finding['final_sev'] 与 ['repeat_note']。

    对每个 (server, origin, axis, port/target) 签名：
      - 当天目标多为老面孔（新目标占比 <= NOVELTY_STABLE）→ WATCH（稳定复现=自动化），
        连续可疑计数清零；
      - 当天目标多为新面孔 → 维持 SUSPICIOUS，连续计数 +1；
      - 连续可疑计数 >= ESCALATE_STREAK_DAYS → 升级 MALICIOUS（持续换目标扫描）；
      - 缺数据/CLEAN/WATCH 的那天都会打断连续计数。
    最后对『未升级、跨多天、且始终是老池子子集』的签名回溯降级为 WATCH，
    避免首次出现那天因无历史可比而被误判可疑。

    openai_auth 轴单独处理：不参与上面的 novelty/streak 逻辑（鉴权域名本身是固定的
    一两个域名，没有"目标"概念），而是核实同一 (server, origin IP) 在前后 OPENAI_CROSSDAY_WINDOW_DAYS 天内
    日期是否有过 >=OPENAI_CROSSDAY_USAGE_MIN 次真实产品域名访问——命中说明这是个真实
    用户，只是当天没怎么用产品，降级为 WATCH；否则维持原判。"""
    ordered = sorted(all_dates)
    usage_by_day = usage_by_day or {}

    groups = defaultdict(dict)  # gkey -> {date: finding}
    for (date, server, oip), flist in all_findings.items():
        for f in flist:
            if f["kind"] == "threat" and f["axis"] == "openai_auth":
                other = usage_by_day.get((server, oip), {})
                best_day, best_usage = None, 0
                for d2, uh in other.items():
                    if d2 == date or abs((_dt.date.fromisoformat(d2) - _dt.date.fromisoformat(date)).days) > OPENAI_CROSSDAY_WINDOW_DAYS:
                        continue
                    if uh > best_usage:
                        best_day, best_usage = d2, uh
                if best_usage >= OPENAI_CROSSDAY_USAGE_MIN:
                    f["final_sev"] = "WATCH"
                    f["repeat_note"] = (
                        f"该 origin 在 {best_day} 有 {best_usage} 次真实产品域名(chat/api)访问记录——"
                        f"是真实在用产品的用户，本次低产品占比更可能是当日鉴权刷新未伴随实际使用，"
                        f"而非注册机，降级为观察。"
                    )
                else:
                    f["final_sev"] = f["sev"]
                    f["repeat_note"] = None
                continue
            if f["kind"] != "threat" or f["axis"] not in ("horiz", "vert", "multiport"):
                f["final_sev"] = f["sev"]
                f["repeat_note"] = None
                continue
            gkey = (server, oip, f["axis"], f["port"], f["target"])
            if date in groups[gkey]:
                # 同签名同日多条（罕见）：合并目标集
                prev = groups[gkey][date]
                prev["key_set"] = frozenset(set(prev["key_set"]) | set(f["key_set"]))
                f["final_sev"] = prev["final_sev"] if "final_sev" in prev else prev["sev"]
                f["repeat_note"] = None
                f["_merged"] = True
            else:
                groups[gkey][date] = f

    for gkey, byday in groups.items():
        present = sorted(byday)
        prior_pool = set()
        streak = 0
        escalated = False
        for d in ordered:
            if d not in byday:
                streak = 0
                continue
            f = byday[d]
            tgt = set(f["key_set"])
            if f["sev"] == "MALICIOUS":
                f["final_sev"] = "MALICIOUS"
                f["repeat_note"] = "当日单日规模已达恶意判定线。"
                streak += 1
            else:
                nov = _novelty(tgt, prior_pool)
                if prior_pool and nov <= NOVELTY_STABLE:
                    f["final_sev"] = "WATCH"
                    f["repeat_note"] = (
                        f"与此前若干天目标高度重合（当日新目标占比 {nov:.0%}）——稳定复现，"
                        f"判为常驻自动化/运维，降级观察。"
                    )
                    streak = 0
                else:
                    streak += 1
                    if streak >= ESCALATE_STREAK_DAYS:
                        f["final_sev"] = "MALICIOUS"
                        f["repeat_note"] = (
                            f"连续 {streak} 天持续可疑，且每天目标多为新面孔（当日新目标占比 {nov:.0%}）"
                            f"——持续性扫描/探测，升级为恶意。"
                        )
                        escalated = True
                    else:
                        f["final_sev"] = "SUSPICIOUS"
                        if not prior_pool:
                            f["repeat_note"] = "首次出现（此前无历史可比对），暂判可疑，优先复核。"
                        else:
                            f["repeat_note"] = (
                                f"当日目标多为新面孔（新目标占比 {nov:.0%}），未构成稳定复现，维持可疑；"
                                f"已连续 {streak} 天，达 {ESCALATE_STREAK_DAYS} 天将升级为恶意。"
                            )
            prior_pool |= tgt

        if not escalated and len(present) >= 2:
            for d in present:
                f = byday[d]
                if f["final_sev"] != "SUSPICIOUS":
                    continue
                others = set()
                for d2 in present:
                    if d2 != d:
                        others |= set(byday[d2]["key_set"])
                nov = _novelty(set(f["key_set"]), others)
                if nov <= NOVELTY_STABLE:
                    f["final_sev"] = "WATCH"
                    f["repeat_note"] = (
                        f"其目标集是其它天已见目标的子集（新目标占比 {nov:.0%}）——整体稳定复现，"
                        f"判为常驻自动化，降级观察。"
                    )
    return all_findings


# ---------------- 报告渲染 ----------------

def clean_summary_hint(origins):
    hostnames_seen = set()
    reality_seen = set()
    sample_counts = []
    for o in origins:
        for d in o.dests:
            if not is_ipv4(d.host):
                low = d.host.lower()
                for hint in KNOWN_SERVICE_HINTS:
                    if hint in low:
                        hostnames_seen.add(hint)
                        break
                for hint in REALITY_SNI_HINTS:
                    if hint in low:
                        reality_seen.add(hint)
                        break
            sample_counts.append(d.count)
    top_services = ", ".join(sorted(hostnames_seen)[:5]) if hostnames_seen else "常见域名/服务"
    hi = max(sample_counts) if sample_counts else 0
    lo = min(sample_counts) if sample_counts else 0
    return top_services, lo, hi, sorted(reality_seen)


def top_dest_for_origin(origin):
    candidates = [(d, False) for d in origin.dests]
    if origin.excluded:
        host, port, count, _pct = origin.excluded
        candidates.append((Dest(host, port, count), True))
    if not candidates:
        return None, False
    return max(candidates, key=lambda c: c[0].count)


def format_origin_block(origin, sev, findings):
    lines = [f"[{sev}] Origin {origin.ip} (总失败次数 {origin.total})"]
    for f in findings:
        lines.append(f["detail"])
    if origin.excluded:
        host, port, count, pct = origin.excluded
        lines.append(f"  [已被原报告排除的高频噪音: {host}:{port}, {count} 次, 占该 origin 总量 {pct}%]")
    for f in findings:
        lines.append(f"  原因: {f['reason']}")
        if f.get("repeat_note"):
            lines.append(f"  跨天: {f['repeat_note']}")
    return "\n".join(lines)


def render_server_report(server, origins, findings_by_origin, fleet_shared):
    # 汇总每个 origin 的最终严重度
    per_origin = {}  # oip -> (sev, threat_findings, torrent_findings)
    for o in origins:
        flist = findings_by_origin.get(o.ip, [])
        threats = [f for f in flist if f["kind"] == "threat"]
        torrents = [f for f in flist if f["kind"] == "torrent"]
        sev = "CLEAN"
        for f in threats:
            sev = sev_max(sev, f["final_sev"])
        per_origin[o.ip] = (sev, threats, torrents)

    buckets = {"MALICIOUS": [], "SUSPICIOUS": [], "WATCH": [], "INFO": [], "CLEAN": []}
    for o in origins:
        buckets[per_origin[o.ip][0]].append(o)
    torrent_origins = [o for o in origins if per_origin[o.ip][2]]

    out = []
    out.append(f"连接日志（失败）分类报告 — {server}")
    out.append(
        f"Origin 总数: {len(origins)} | 恶意: {len(buckets['MALICIOUS'])} | "
        f"可疑: {len(buckets['SUSPICIOUS'])} | 关注(跨天复现): {len(buckets['WATCH'])} | "
        f"信息: {len(buckets['INFO'])} | "
        f"P2P/BT: {len(torrent_origins)} | 干净: {len(buckets['CLEAN'])}"
    )
    out.append("")

    out.append("===== 逐 IP 状态总览 (状态 / 是否扫描 / P2P / 总失败次数 / 最多失败目的地) =====")
    for o in sorted(origins, key=lambda x: -x.total):
        sev, threats, torrents = per_origin[o.ip]
        td, td_excl = top_dest_for_origin(o)
        if td:
            td_str = f"{td.host}:{td.port} ({td.count}次)"
            if td_excl:
                td_str += " [原报告已判定为重复噪音]"
        else:
            td_str = "(无记录)"
        out.append(
            f"{o.ip:<16} | 状态:{sev:<10} | 扫描:{'是' if threats else '否'} | "
            f"P2P/BT:{'是' if torrents else '否'} | 总失败次数:{o.total:<8} | 最多失败目的地: {td_str}"
        )
    out.append("")

    for level, title in [("MALICIOUS", "MALICIOUS 详情（疑似扫描/僵尸网络探测）"),
                         ("SUSPICIOUS", "SUSPICIOUS 详情（可疑，建议人工复核）"),
                         ("WATCH", "WATCH 详情（跨天稳定复现，疑似常驻自动化/运维，仅关注）"),
                         ("INFO", "INFO 详情（信息级，探索性判定，非威胁，仅供参考）")]:
        rows = sorted(buckets[level], key=lambda x: -x.total)
        if rows:
            out.append(f"===== {title} =====")
            for o in rows:
                _sev, threats, _t = per_origin[o.ip]
                out.append(format_origin_block(o, level, threats))
                out.append("")

    torrent_only = [o for o in torrent_origins
                    if per_origin[o.ip][0] in ("CLEAN", "INFO")]
    if torrent_only:
        out.append("===== P2P/BitTorrent 标记详情（ToS 风险，非安全威胁） =====")
        for o in sorted(torrent_only, key=lambda x: -x.total):
            out.append(f"Origin {o.ip} (总失败次数 {o.total})")
            for f in per_origin[o.ip][2]:
                out.append(f"  {f['reason']}")
                if f.get("repeat_note"):
                    out.append(f"  跨天: {f['repeat_note']}")
            out.append("")

    # 每目的地汇总 + 机队共享标注
    dest_totals = {}
    for o in origins:
        for d in o.dests:
            e = dest_totals.setdefault((d.host, d.port), [0, set()])
            e[0] += d.count
            e[1].add(o.ip)
        if o.excluded:
            host, port, count, _p = o.excluded
            e = dest_totals.setdefault((host, port), [0, set()])
            e[0] += count
            e[1].add(o.ip)
    top_dests = sorted(dest_totals.items(), key=lambda kv: -kv[1][0])[:10]
    out.append("===== 本服务器最常失败的目的地 TOP 10（跨全部 origin 汇总） =====")
    if top_dests:
        for (host, port), (total, oips) in top_dests:
            tag = "  [机队共享应用]" if (host, port) in fleet_shared else ""
            out.append(f"  {host}:{port} — 合计 {total} 次失败，来自 {len(oips)} 个 origin{tag}")
    else:
        out.append("（无）")
    out.append("")

    out.append("===== CLEAN 汇总说明 =====")
    clean = buckets["CLEAN"]
    if clean:
        top_services, lo, hi, reality = clean_summary_hint(clean)
        out.append(
            f"干净 origin 共 {len(clean)} 个：目的地多为可识别的正规域名/服务"
            f"（{top_services} 等），未见规模化扫描/入侵特征。"
        )
        if reality:
            out.append(
                f"其中出现 {', '.join(reality)} 等大厂域名目的地——符合 IDC 客户自建 REALITY 节点"
                f"「借用知名域名做 SNI」的握手特征，属预期流量，非可疑连接（本引擎对域名目的地不做威胁判定）。"
            )
        out.append("具体 IP 列表: " + ", ".join(o.ip for o in clean))
    else:
        out.append("（无）")

    return {
        "report_text": "\n".join(out),
        "n_origins": len(origins),
        "buckets": {k: [o.ip for o in v] for k, v in buckets.items()},
        "torrent": [o.ip for o in torrent_origins],
        "per_origin": per_origin,
    }


# ---------------- 主流程 ----------------

def discover_day_dirs(prefix):
    days = []
    for p in sorted(BASE_DIR.glob(f"{prefix}_*")):
        raw = p / "raw"
        if raw.is_dir():
            date = p.name[len(prefix) + 1:]
            days.append((date, p, raw))
    return days


def main():
    day_dirs = discover_day_dirs("warning")
    if not day_dirs:
        print("未发现 warning_YYYY-MM-DD/raw 目录。")
        return

    # 装载全部天
    loaded = []  # (date, dir, {server: [Origin]})
    for date, dpath, raw in day_dirs:
        per_server = {}
        for f in sorted(raw.glob("*.txt")):
            per_server[f.stem] = parse_file(f)
        loaded.append((date, dpath, per_server))

    fleet_shared, dp_servers, fleet_shared_domains, domain_servers = build_fleet_index(
        [(d, ps) for d, _dp, ps in loaded])

    # 逐天逐服务器分析 → findings
    all_findings = {}  # (date, server, oip) -> [finding]
    for date, _dpath, per_server in loaded:
        for server, origins in per_server.items():
            for o in origins:
                all_findings[(date, server, o.ip)] = analyze_origin(
                    o, fleet_shared_domains, fleet_shared)

    # 每个 (server, origin IP) 在每一天的产品域名命中数，供 openai_auth 轴跨天核实使用
    usage_by_day = defaultdict(dict)
    for date, _dpath, per_server in loaded:
        for server, origins in per_server.items():
            for o in origins:
                uh = sum(d.count for d in effective_dests(o) if d.host in OPENAI_USAGE_DOMAINS)
                usage_by_day[(server, o.ip)][date] = uh

    apply_cross_day(all_findings, [d for d, _dp, _ps in loaded], usage_by_day)
    apply_cross_node(all_findings)

    # 出每天每服务器报告
    fleet_rows = []  # (date, server, oip, sev, is_torrent)
    for date, dpath, per_server in loaded:
        result_dir = dpath / "result"
        result_dir.mkdir(exist_ok=True)
        for server, origins in per_server.items():
            fbo = {o.ip: all_findings[(date, server, o.ip)] for o in origins}
            r = render_server_report(server, origins, fbo, fleet_shared)
            (result_dir / f"{server}.txt").write_text(r["report_text"] + "\n", encoding="utf-8")
            for sev, ips in r["buckets"].items():
                for ip in ips:
                    fleet_rows.append((date, server, ip, sev, ip in r["torrent"]))

    write_fleet_summary(loaded, all_findings, fleet_shared, dp_servers, fleet_shared_domains, domain_servers)

    n_mal = sum(1 for _d, _s, _i, sev, _t in fleet_rows if sev == "MALICIOUS")
    n_susp = sum(1 for _d, _s, _i, sev, _t in fleet_rows if sev == "SUSPICIOUS")
    n_watch = sum(1 for _d, _s, _i, sev, _t in fleet_rows if sev == "WATCH")
    n_info = sum(1 for _d, _s, _i, sev, _t in fleet_rows if sev == "INFO")
    n_bt = sum(1 for _d, _s, _i, _sev, t in fleet_rows if t)
    print(f"[warning] 处理 {len(loaded)} 天。MALICIOUS={n_mal} SUSPICIOUS={n_susp} "
          f"WATCH={n_watch} INFO={n_info} P2P/BT={n_bt}。跨天汇总: FLEET_SUMMARY_warning.txt")


def finding_trigger(f):
    """一句话说明这条 finding 因何触发（用于汇总清单）。"""
    if f["axis"] == "horiz":
        port = f["port"]
        label = "telnet" if port in TELNET_PORTS else "高危"
        susp_min, mal_min = PORT_THRESHOLDS.get(port, (N_MIN_SUSPICIOUS, N_MIN_MALICIOUS))
        return (f"横向高危端口扫描 — 端口 {port}（{label}）对 {len(f['key_set'])} 个"
                f"互不相关公网 IP 发起连接（阈值 可疑≥{susp_min}/恶意≥{mal_min}）")
    if f["axis"] == "vert":
        return (f"纵向单目标端口扫描 — 对 {f['target']} 命中 {len(f['key_set'])} 个 ≤1024 非常见端口"
                f"（阈值 可疑≥{N_LOW_PORTS_SUSPICIOUS}/恶意≥{N_LOW_PORTS_MALICIOUS}）")
    if f["axis"] == "torrent":
        return f"P2P/BT — 命中 {len(f['key_set'])} 个不同 IP 的 BitTorrent 特征端口（阈值≥{TORRENT_MIN_DISTINCT}）"
    if f["axis"] == "openai_auth":
        return f"OpenAI/ChatGPT 鉴权滥用 — {f['detail'].strip()}（阈值 鉴权≥{OPENAI_AUTH_MIN_HITS} 且产品占比≤{OPENAI_USAGE_MAX_RATIO:.0%}）"
    if f["axis"] == "domain_scatter":
        return (f"域名目的地分布过散 — {f['detail'].strip()}"
                f"（阈值 不同域名≥{DOMAIN_SCATTER_MIN_DISTINCT} 且最大域名占比≤{DOMAIN_SCATTER_MAX_TOP_SHARE:.0%}）")
    if f["axis"] == "multiport":
        return (f"多端口横向扫描 — {f['detail'].strip()}"
                f"（阈值 被多端口探测的 IP 数 可疑≥{MULTIPORT_SUSPICIOUS}/恶意≥{MULTIPORT_MALICIOUS}）")
    if f["axis"] == "domain_storm":
        return (f"单域名连接风暴 — {f['detail'].strip()}"
                f"（阈值 当日≥{DOMAIN_STORM_MIN_HITS} 次、跨度≥{DOMAIN_STORM_MIN_SPAN_SEC} 秒"
                f"且持续≥{DOMAIN_STORM_MIN_RATE} 次/秒）")
    if f["axis"] == "mining":
        return (f"挖矿会话 — {f['detail'].strip()}"
                f"（命中 stratum 端口或 ≥{MINING_SESSION_MIN_HITS} 次持续会话）")
    if f["axis"] == "mining_web":
        return f"矿池网站访问（信息级，非挖矿）— {f['detail'].strip()}"
    if f["axis"] == "attack_meter":
        return f"{f['detail'].strip()}（当日 ≥{ATTACK_METER_MIN_HITS} 次判可疑，更少为信息级）"
    if f["axis"] == "proxyware":
        return f"{f['detail'].strip()}（客户端端点命中即判恶意）"
    if f["axis"] == "proxyware_site":
        return f"{f['detail'].strip()}（只访问品牌官网、未连客户端端点）"
    if f["axis"] == "p2p_shape":
        return (f"{f['detail'].strip()}（阈值 对端≥{P2P_SHAPE_MIN_PEERS} 且不同端口≥{P2P_SHAPE_MIN_PORTS}）")
    if f["axis"] in ("mail_spray", "cdn_probe", "netsample", "subnet_sweep", "portseq"):
        thr = {
            "mail_spray": f"阈值 /16 数 可疑≥{MAIL_SPRAY_SUSPICIOUS}/恶意≥{MAIL_SPRAY_MALICIOUS}",
            "cdn_probe": f"信息级；阈值 单端口≥{NETSAMPLE_MIN_IPS} 个 IP、每 /24 约一个、Cloudflare 段占比≥{NETSAMPLE_CDN_SHARE:.0%}",
            "netsample": f"阈值 单端口≥{NETSAMPLE_MIN_IPS} 个 IP、每 /24 约一个、每 /16 ≥{NETSAMPLE_MIN_IPS_PER_16} 个",
            "subnet_sweep": f"阈值 同一 /24 内≥{SWEEP_MIN_HOSTS} 台且低命中占比≥{SCAN_LOWHIT_SHARE:.0%}",
            "portseq": f"阈值 连号端口 可疑≥{PORTSEQ_MIN_RUN}/恶意≥{PORTSEQ_MALICIOUS_RUN}",
        }[f["axis"]]
        return f"{f['detail'].strip()}（{thr}）"
    return f["axis"]


_AXIS_LABEL = {
    "horiz": "高危端口横扫", "vert": "单目标端口扫描", "multiport": "多端口横扫", "portseq": "顺序端口扫描",
    "mail_spray": "邮件撒网", "netsample": "网段抽样扫描", "subnet_sweep": "/24 横扫", "cdn_probe": "CDN 抽样探测",
    "proxyware": "卖带宽", "proxyware_site": "卖带宽官网", "domain_storm": "连接风暴", "attack_meter": "流量计数站",
    "openai_auth": "OpenAI 注册机", "domain_scatter": "域名过散", "mining": "挖矿", "mining_web": "矿池网站",
    "xref": "交叉比对",
}


def merged_overview(all_findings, levels=("MALICIOUS", "SUSPICIOUS")):
    """按「节点-IP」合并多天：同一台机器只占一行，给出级别、天数、首末日期和触发原因（v1.3.0）。
    逐日清单仍保留在下方；这里只是为了不让一台整月命中的机器淹没其余告警。"""
    per = {}
    for (date, server, oip), flist in all_findings.items():
        threats = [f for f in flist if f["kind"] == "threat"]
        sev = "CLEAN"
        for f in threats:
            sev = sev_max(sev, f["final_sev"])
        if sev not in levels:
            continue
        e = per.setdefault((server, oip), {"sev": "CLEAN", "days": set(), "axes": defaultdict(int)})
        e["sev"] = sev_max(e["sev"], sev)
        e["days"].add(date)
        for f in threats:
            if f["final_sev"] in levels:
                e["axes"][_AXIS_LABEL.get(f["axis"], f["axis"])] += 1
    out = []
    for lvl in levels:
        rows = sorted(((k, v) for k, v in per.items() if v["sev"] == lvl), key=lambda kv: (-len(kv[1]["days"]), kv[0]))
        out.append(f"===== 按机器合并：{lvl}（{len(rows)} 台；同一台机器多天只列一行，逐日明细见下方清单） =====")
        if not rows:
            out.append("  （无）")
        for (server, oip), v in rows:
            d = sorted(v["days"])
            axes = "、".join(f"{a}×{n}" for a, n in sorted(v["axes"].items(), key=lambda kv: -kv[1]))
            out.append(f"  {server} - {oip}  {len(d)} 天（{d[0]} ~ {d[-1]}）  {axes}")
        out.append("")
    return out


def write_fleet_summary(loaded, all_findings, fleet_shared, dp_servers, fleet_shared_domains=frozenset(), domain_servers=None):
    lines = []
    lines.append("连接日志（失败）跨天分析总览 FLEET_SUMMARY")
    lines.append(f"覆盖日期: {', '.join(d for d, _p, _s in loaded)}")
    lines.append("注意：origin 是内网地址，不同节点的相同 IP 不代表同一设备，统计以「节点-IP」为单位。")
    lines.append("")

    lines.extend(merged_overview(all_findings))

    flagged = defaultdict(list)  # sev -> [line]
    torrent = []
    for (date, server, oip), flist in sorted(all_findings.items()):
        threats = [f for f in flist if f["kind"] == "threat"]
        sev = "CLEAN"
        for f in threats:
            sev = sev_max(sev, f["final_sev"])
        if sev != "CLEAN":
            block = [f"  [{sev}] {date} {server} - {oip}"]
            for f in threats:
                if f["final_sev"] == "CLEAN":
                    continue
                block.append(f"      触发: {finding_trigger(f)}")
                if f.get("repeat_note"):
                    block.append(f"      定级: {f['repeat_note']}")
            flagged[sev].append("\n".join(block))
        for f in flist:
            if f["kind"] == "torrent":
                torrent.append(f"  [P2P/BT] {date} {server} - {oip}\n      触发: {finding_trigger(f)}")

    for sev in ["MALICIOUS", "SUSPICIOUS", "WATCH", "INFO"]:
        lines.append(f"===== {sev} 清单 =====")
        lines.extend(flagged[sev] if flagged[sev] else ["  （无）"])
        lines.append("")

    lines.append("===== P2P/BitTorrent 清单（ToS 风险，非安全威胁） =====")
    lines.extend(torrent if torrent else ["  （无）"])
    lines.append("")

    lines.append(f"===== 机队共享应用流量（同一 目的地IP:端口 出现在 >={FLEET_SHARED_MIN_SERVERS} 个节点，判为共享应用已从威胁判定排除） =====")
    shared_sorted = sorted(((k, len(dp_servers[k])) for k in fleet_shared), key=lambda x: -x[1])[:40]
    if shared_sorted:
        for (host, port), n in shared_sorted:
            lines.append(f"  {host}:{port} — 出现在 {n} 个节点")
    else:
        lines.append("  （无）")
    lines.append("")

    lines.append(f"===== 机队共享域名白名单（同一域名出现在 >={FLEET_SHARED_DOMAIN_MIN_SERVERS} 个节点，判为机队通用基础设施，"
                 f"已从「域名分布过散」轴的统计里剔除） =====")
    domain_servers = domain_servers or {}
    shared_domain_sorted = sorted(
        ((h, len(domain_servers[h])) for h in fleet_shared_domains), key=lambda x: -x[1])[:40]
    if shared_domain_sorted:
        for host, n in shared_domain_sorted:
            lines.append(f"  {host} — 出现在 {n} 个节点")
        if len(fleet_shared_domains) > 40:
            lines.append(f"  ...（共 {len(fleet_shared_domains)} 个域名进入白名单，仅显示覆盖节点数最多的 40 个）")
    else:
        lines.append("  （无）")

    (BASE_DIR / "FLEET_SUMMARY_warning.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
