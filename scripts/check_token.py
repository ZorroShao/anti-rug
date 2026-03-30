#!/usr/bin/env python3
"""
Web3 代币防雷检测脚本 v3 - 专家级交叉验证引擎
Anti-Rug Token Security Checker - Expert Cross-Validation Engine

架构说明：
  本脚本执行完整的「场景分类 → 一票否决 → 交叉验证 → 动态评分 → 综合结论」流程。
  不再逐条机械输出警告，而是对指标间关系进行联动推理后输出结构化专家报告。

用法:
    python check_token.py --chain_id 56 --contract_address 0x...
    python check_token.py --chain_id 1 --contract_address 0x... --api_gateway https://your-proxy.com

依赖: pip install requests
"""

import argparse
import json
import logging
import sys
import time
from typing import Optional

import requests

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════
# 配置常量
# ══════════════════════════════════════════════════════════════

GOPLUS_ENDPOINTS = [
    "https://api.gopluslabs.io",
    "https://api.gopluslabs.io",   # 网络抖动容错重试
]

DEAD_ADDRESSES = {
    "0x0000000000000000000000000000000000000000",
    "0x000000000000000000000000000000000000dead",
    "0xdead000000000000000042069420694206942069",
    "0x0000000000000000000000000000000000000001",
}

CHAIN_NAMES = {
    "1":     "Ethereum Mainnet",
    "56":    "BNB Smart Chain (BSC)",
    "137":   "Polygon",
    "42161": "Arbitrum One",
    "8453":  "Base",
    "10":    "Optimism",
    "43114": "Avalanche C-Chain",
    "solana": "Solana",
}

REQUEST_TIMEOUT = 8
RETRY_WAIT = 1.2

# ── 场景 A 关键词库 ────────────────────────────────────────────
SCENARIO_A_SYMBOLS = {
    "usdt", "usdc", "fdusd", "tusd", "busd", "dai", "usdd", "pyusd",
    "lusd", "frax", "usdp", "gusd", "susd", "cusd", "musd", "ousd",
    "weth", "wbtc", "wbnb", "wmatic", "wavax", "wftm", "wop",
    "btcb", "eth",
}
SCENARIO_A_NAME_KEYWORDS = [
    "binance-peg", "peg ", " peg", "wrapped ", "bridged ",
    "tether", "circle", "usd coin", "frax", "dai stablecoin",
]

# ── 场景 B：持有者数量阈值 ────────────────────────────────────
SCENARIO_B_MIN_HOLDERS = 500

# ── 已知协议/DEX 地址标签关键词（GoPlus tag 字段）─────────────
PROTOCOL_TAGS = {
    "pancakeswap", "uniswap", "sushiswap", "curve", "aave", "compound",
    "venus", "alpaca", "biswap", "dodo", "balancer", "lido", "staking",
    "pool", "treasury", "reserve", "governance", "timelock", "multisig",
    "gnosis", "safe", "lock", "vesting",
}


# ══════════════════════════════════════════════════════════════
# 工具函数
# ══════════════════════════════════════════════════════════════

def safe_float(value, default=0.0):
    try:
        return float(value) if value not in (None, "", "null") else default
    except (ValueError, TypeError):
        return default


def is_flag(val):
    return str(val).strip() == "1"


def addr_is_dead(addr):
    return not addr or str(addr).lower() in DEAD_ADDRESSES


def holder_tag_is_protocol(holder):
    tag = str(holder.get("tag", "")).lower()
    return any(kw in tag for kw in PROTOCOL_TAGS)


# ══════════════════════════════════════════════════════════════
# API 请求（含大陆网络回退机制）
# ══════════════════════════════════════════════════════════════

def fetch_goplus(chain_id, contract_address, custom_gateway=""):
    endpoints = []
    if custom_gateway:
        endpoints.append(custom_gateway.rstrip("/"))
    endpoints.extend(GOPLUS_ENDPOINTS)

    addr_lower = contract_address.lower()

    for i, base in enumerate(endpoints):
        url = f"{base}/api/v1/token_security/{chain_id}?contract_addresses={contract_address}"
        try:
            logger.info(f"[GoPlus] 尝试端点 [{i+1}/{len(endpoints)}]: {base}")
            resp = requests.get(
                url,
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": "AntiRugCN/3.0", "Accept": "application/json"},
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("code") == 1:
                    result = data.get("result") or {}
                    if not result:
                        return None
                    token_data = result.get(addr_lower) or result.get(contract_address)
                    if token_data:
                        return token_data
                    return None
                logger.warning(f"[GoPlus] code={data.get('code')}: {data.get('message')}")
            else:
                logger.warning(f"[GoPlus] HTTP {resp.status_code}")
        except requests.exceptions.Timeout:
            logger.warning(f"[GoPlus] 超时 ({REQUEST_TIMEOUT}s): {base}")
        except requests.exceptions.ConnectionError as e:
            logger.warning(f"[GoPlus] 连接失败: {e}")
        except (json.JSONDecodeError, KeyError) as e:
            logger.warning(f"[GoPlus] 解析失败: {e}")

        if i < len(endpoints) - 1:
            time.sleep(RETRY_WAIT)

    return None


# ══════════════════════════════════════════════════════════════
# Step 1：场景分类引擎
# ══════════════════════════════════════════════════════════════

def classify_scenario(raw):
    """
    返回 dict，包含：scenario(A/B/C), label, confidence, rationale, tolerance
    """
    name   = str(raw.get("token_name",   "")).strip().lower()
    symbol = str(raw.get("token_symbol", "")).strip().lower()
    try:
        holder_count = int(raw.get("holder_count", 0) or 0)
    except (ValueError, TypeError):
        holder_count = 0

    # 场景 A 判断
    symbol_match = symbol in SCENARIO_A_SYMBOLS
    name_match   = any(kw in name for kw in SCENARIO_A_NAME_KEYWORDS)
    if symbol_match or name_match:
        confidence = "high" if (symbol_match and name_match) else "medium"
        matched_by = []
        if symbol_match:
            matched_by.append(f"Symbol '{symbol.upper()}' 在主流锚定资产白名单中")
        if name_match:
            matched_by.append(f"名称含跨链/机构关键词（'{raw.get('token_name','')}'）")
        return {
            "scenario":   "A",
            "label":      "主流锚定资产 / 机构稳定币",
            "confidence": confidence,
            "rationale":  "；".join(matched_by),
            "tolerance":  "极高——中心化机构权限属正常设计，适用特殊解读框架",
        }

    # 场景 B 判断
    note = str(raw.get("note", "")).lower()
    b_signals = []
    if holder_count >= SCENARIO_B_MIN_HOLDERS:
        b_signals.append(f"持有者 {holder_count:,} 人，有一定用户基础")
    if any(kw in note for kw in ["defi", "gamefi", "nft", "dao", "governance", "protocol"]):
        b_signals.append("GoPlus note 标注为生态类项目")
    if b_signals:
        return {
            "scenario":   "B",
            "label":      "生态价值币 / DeFi / GameFi",
            "confidence": "medium",
            "rationale":  "；".join(b_signals),
            "tolerance":  "中等——允许项目方保留升级权限和财库集中持仓，严查隐藏陷阱",
        }

    # 默认场景 C
    return {
        "scenario":   "C",
        "label":      "Meme 币 / 早期土狗 / 未知新币",
        "confidence": "high" if holder_count < 100 else "medium",
        "rationale":  (
            f"不符合 A/B 类特征；持有者 {holder_count:,} 人"
            + ("（极少，高度早期）" if holder_count < 100 else "")
        ),
        "tolerance":  "极低——所有中心化权限均视为潜在跑路工具，严格审查全部指标",
    }


# ══════════════════════════════════════════════════════════════
# Step 2：提取原始指标
# ══════════════════════════════════════════════════════════════

def extract_indicators(raw):
    """提取并计算所有需要的指标，返回 dict"""
    owner_addr = str(raw.get("owner_address", "") or "")

    lp_holders = raw.get("lp_holders", []) or []
    lp_locked_pct = 0.0
    if isinstance(lp_holders, list):
        for lp in lp_holders:
            if is_flag(lp.get("is_locked", "0")):
                lp_locked_pct += safe_float(lp.get("percent")) * 100

    holders = raw.get("holders", []) or []
    top10_pct = 0.0
    protocol_held_pct = 0.0
    if isinstance(holders, list):
        for h in holders[:10]:
            pct = safe_float(h.get("percent")) * 100
            top10_pct += pct
            if holder_tag_is_protocol(h) or addr_is_dead(h.get("address", "")):
                protocol_held_pct += pct

    try:
        holder_count = int(raw.get("holder_count", 0) or 0)
    except (ValueError, TypeError):
        holder_count = 0

    return {
        # 基础
        "token_name":    raw.get("token_name", "未知"),
        "token_symbol":  raw.get("token_symbol", "未知"),
        "total_supply":  str(raw.get("total_supply", "未知")),
        "holder_count":  holder_count,
        "creator_addr":  str(raw.get("creator_address", "")),
        "owner_addr":    owner_addr,
        "owner_is_dead": addr_is_dead(owner_addr),
        # 安全指标
        "is_honeypot":             is_flag(raw.get("is_honeypot", "0")),
        "buy_tax":                 safe_float(raw.get("buy_tax")),
        "sell_tax":                safe_float(raw.get("sell_tax")),
        "is_mintable":             is_flag(raw.get("is_mintable", "0")),
        "has_blacklist":           is_flag(raw.get("is_blacklist", "0")),
        "is_open_source":          is_flag(raw.get("is_open_source", "0")),
        "is_proxy":                is_flag(raw.get("is_proxy", "0")),
        "can_take_back_ownership": is_flag(raw.get("can_take_back_ownership", "0")),
        "owner_change_balance":    is_flag(raw.get("owner_change_balance", "0")),
        "hidden_owner":            is_flag(raw.get("hidden_owner", "0")),
        "selfdestruct":            is_flag(raw.get("selfdestruct", "0")),
        "external_call":           is_flag(raw.get("external_call", "0")),
        "is_whitelisted":          is_flag(raw.get("is_whitelisted", "0")),
        "trading_cooldown":        is_flag(raw.get("trading_cooldown", "0")),
        "is_anti_whale":           is_flag(raw.get("is_anti_whale", "0")),
        # LP & 持仓
        "lp_holders":        lp_holders,
        "lp_locked_pct":     round(lp_locked_pct, 2),
        "holders":           holders,
        "top10_pct":         round(top10_pct, 2),
        "protocol_held_pct": round(protocol_held_pct, 2),
    }


# ══════════════════════════════════════════════════════════════
# Step 3：一票否决检测（Fatal Findings）
# ══════════════════════════════════════════════════════════════

def check_fatal(ind, scenario):
    """
    无论场景，触发任意一项即终止正常评估流程。
    场景 A 若触发，额外注明「疑似仿盘」。
    """
    fatals = []
    is_a = (scenario["scenario"] == "A")

    if ind["is_honeypot"]:
        fatals.append({
            "code": "HONEYPOT",
            "description": "🛑 貔貅盘（Honeypot）：模拟卖出失败，代币无法卖出",
            "implication": (
                "该合约自称主流资产但被检测为貔貅——极大概率为仿冒诈骗合约" if is_a
                else "买入资金将被永久锁死，无法取回，这是最常见的链上骗局"
            ),
        })

    if ind["sell_tax"] > 49:
        fatals.append({
            "code": "TAX_CRITICAL",
            "description": f"🛑 卖出税高达 {ind['sell_tax']:.1f}%（超过49%一票否决线）",
            "implication": (
                "正规主流资产税率应为0%，高税率几乎可确认为仿盘" if is_a
                else "超高卖出税等同于无法卖出，买入资金实质上被锁死"
            ),
        })

    if ind["selfdestruct"]:
        fatals.append({
            "code": "SELFDESTRUCT",
            "description": "🛑 合约含自毁函数（selfdestruct）",
            "implication": "团队可一键销毁合约，所有持仓代币瞬间归零，无任何预警",
        })

    if ind["hidden_owner"]:
        fatals.append({
            "code": "HIDDEN_OWNER",
            "description": "🛑 存在隐藏 Owner",
            "implication": "合约实际控制权被刻意藏匿，可随时在链上对代币为所欲为",
        })

    if ind["owner_change_balance"]:
        fatals.append({
            "code": "BALANCE_MANIPULATION",
            "description": "🛑 Owner 可任意修改任何地址的代币余额",
            "implication": "团队可直接将你的持仓清零或凭空增加自己的余额，这是最高级别的合约后门",
        })

    if ind["can_take_back_ownership"]:
        fatals.append({
            "code": "OWNERSHIP_RECLAIM",
            "description": "🛑 合约 Owner 权限可被重新夺回",
            "implication": "即使当前显示已 Renounce，团队仍可通过隐藏机制重新取得控制权，权限放弃形同虚设",
        })

    return fatals


# ══════════════════════════════════════════════════════════════
# Step 4：交叉验证引擎（Cross-Validation）
# ══════════════════════════════════════════════════════════════

def cross_validate(ind, scenario):
    """
    对指标间关系进行联动推理，识别三类关系：
      neutralized : 风险被中和（如有增发代码但 Owner 已死）
      amplified   : 风险被放大（如高税率 + Meme 币场景）
      contextual  : 上下文合理化（如 DEX 地址导致的集中度）
    每项返回 score_delta 对风险评分的修正值。
    """
    findings = []
    sc = scenario["scenario"]

    # ── CV-01：增发权限 × Owner 状态 ──────────────────────────
    if ind["is_mintable"] and ind["owner_is_dead"]:
        findings.append({
            "type": "neutralized",
            "indicators": ["is_mintable", "owner_address"],
            "conclusion": (
                "✅【增发风险已中和】合约虽含增发函数（is_mintable=True），"
                "但 Owner 已打入黑洞地址，当前无任何账户具备调用增发权限的能力。"
                "增发代码形同虚设，实际风险与无增发合约等同。"
            ),
            "score_delta": -15,
        })
    elif ind["is_mintable"] and not ind["owner_is_dead"] and sc == "C":
        findings.append({
            "type": "amplified",
            "indicators": ["is_mintable", "owner_address"],
            "conclusion": (
                "🔴【增发风险放大】合约不仅可以增发，且 Owner 地址仍在活跃控制中。"
                f"持有者仅 {ind['holder_count']:,} 人，流动性薄弱，"
                "团队随时可增发打压价格后出货，这是 Meme 币最常见的割韭菜路径。"
            ),
            "score_delta": +20,
        })

    # ── CV-02：持仓集中度 × 协议地址识别 ────────────────────
    if ind["top10_pct"] > 40:
        effective = max(0, ind["top10_pct"] - ind["protocol_held_pct"])
        if ind["protocol_held_pct"] > 20:
            findings.append({
                "type": "contextual",
                "indicators": ["top10_holders_pct", "protocol_held_pct"],
                "conclusion": (
                    f"ℹ️【持仓集中度重新解读】前10地址持仓 {ind['top10_pct']:.1f}%，"
                    f"但其中 {ind['protocol_held_pct']:.1f}% 归属于已知 DEX 资金池、"
                    f"质押合约或黑洞地址等协议地址。"
                    f"剔除协议地址后，实际「可疑集中度」仅约 {effective:.1f}%，"
                    "持仓结构基本健康，不构成庄家控盘特征。"
                ),
                "score_delta": -10,
            })
        else:
            findings.append({
                "type": "amplified",
                "indicators": ["top10_holders_pct"],
                "conclusion": (
                    f"⚠️【持仓高度集中】前10地址持仓 {ind['top10_pct']:.1f}%，"
                    f"协议/黑洞地址仅占 {ind['protocol_held_pct']:.1f}%，"
                    f"实际可疑集中持仓约 {effective:.1f}%。"
                    "存在明显庄家或团队控盘风险，大额抛售可造成价格雪崩。"
                ),
                "score_delta": +15,
            })

    # ── CV-03：代理合约 × 场景适配 ───────────────────────────
    if ind["is_proxy"]:
        if sc in ("A", "B"):
            findings.append({
                "type": "contextual",
                "indicators": ["is_proxy"],
                "conclusion": (
                    "ℹ️【代理合约（场景合理）】检测到可升级代理合约架构。"
                    "对于主流稳定币或有实际业务的 DeFi 协议，可升级架构是行业标准实践，"
                    "便于修复漏洞和迭代功能，通常配合多签或时间锁使用，本身不等同于风险。"
                ),
                "score_delta": -5,
            })
        else:
            findings.append({
                "type": "amplified",
                "indicators": ["is_proxy"],
                "conclusion": (
                    "⚠️【代理合约（C类危险）】Meme 币使用可升级合约架构高度可疑。"
                    "团队可在任意时刻将合约逻辑替换为貔貅版本：正常时表现良好骗取信任，"
                    "获利后偷换底层代码再实施 Rug，是一种高级诈骗手法。"
                ),
                "score_delta": +15,
            })

    # ── CV-04：黑名单功能 × 场景适配 ─────────────────────────
    if ind["has_blacklist"]:
        if sc == "A":
            findings.append({
                "type": "contextual",
                "indicators": ["has_blacklist"],
                "conclusion": (
                    "✅【黑名单（合规冻结机制）】主流稳定币（如 USDT/USDC）"
                    "必须具备冻结涉诈和制裁地址的能力，这是监管合规要求。"
                    "Tether 和 Circle 均已多次配合 OFAC 制裁冻结地址，"
                    "此项对主流锚定资产属正常机制，非 Rug 风险。"
                ),
                "score_delta": -10,
            })
        else:
            findings.append({
                "type": "amplified",
                "indicators": ["has_blacklist"],
                "conclusion": (
                    "⚠️【黑名单（高危权限）】团队可随时将任意持仓地址加入黑名单，"
                    "被拉黑的地址将永久无法卖出。"
                    "典型「精准收割」手法：养肥高仓位持仓者后，"
                    "在其准备卖出前将其拉黑，资金被永久锁死。"
                ),
                "score_delta": +15,
            })

    # ── CV-05：LP 未锁仓 × 持仓者数量协同 ───────────────────
    if ind["lp_locked_pct"] < 30 and isinstance(ind["lp_holders"], list) and ind["lp_holders"]:
        if sc == "C" and ind["holder_count"] < 200:
            findings.append({
                "type": "amplified",
                "indicators": ["lp_locked_pct", "holder_count"],
                "conclusion": (
                    f"🔴【撤池风险极高】LP 锁仓仅 {ind['lp_locked_pct']:.1f}%，"
                    f"且持有者仅 {ind['holder_count']:,} 人（流动性极薄）。"
                    "团队随时可撤除全部流动性卷款跑路，"
                    "由于持仓者极少，链上几乎无法形成有效价格支撑。"
                    "这是 Rug Pull 的经典预备状态。"
                ),
                "score_delta": +25,
            })

    # ── CV-06：税率区间 × 场景 ───────────────────────────────
    if 10 < ind["sell_tax"] <= 49:
        if sc == "C":
            findings.append({
                "type": "amplified",
                "indicators": ["sell_tax"],
                "conclusion": (
                    f"⚠️【高税率 × Meme 币 = 双重风险】卖出税 {ind['sell_tax']:.1f}% 已超警戒线。"
                    "对于无实际业务的 Meme 币，高税率通常有两个目的："
                    "①强制锁仓（让你不敢轻易卖出）；"
                    "②团队每笔交易均获稳定抽成，持续从散户处抽血。"
                ),
                "score_delta": +20,
            })
        elif sc == "B":
            findings.append({
                "type": "contextual",
                "indicators": ["sell_tax"],
                "conclusion": (
                    f"⚠️【高税率（需核实用途）】卖出税 {ind['sell_tax']:.1f}%。"
                    "部分 DeFi/GameFi 项目使用交易税激励质押或充值金库，"
                    "但高税率本身仍是风险因素，须核实税收流向是否透明且有治理约束。"
                ),
                "score_delta": +10,
            })

    # ── CV-07：未开源 × 增发 × C 类（黑箱增发双重叠加）──────
    if not ind["is_open_source"] and ind["is_mintable"] and sc == "C":
        findings.append({
            "type": "amplified",
            "indicators": ["is_open_source", "is_mintable"],
            "conclusion": (
                "🔴【黑箱增发双重叠加】合约既未开源又可增发：①无法通过审计验证增发逻辑；"
                "②团队可在不透明代码中隐藏额外的恶意增发路径。"
                "两项风险叠加，合约内部极可能存在隐藏后门。"
            ),
            "score_delta": +20,
        })

    # ── CV-08：场景 A 基线全部通过 ───────────────────────────
    if scenario["scenario"] == "A" and not ind["is_honeypot"] and ind["sell_tax"] <= 5:
        findings.append({
            "type": "contextual",
            "indicators": ["scenario_A_baseline"],
            "conclusion": (
                "✅【主流资产框架验证通过】该代币通过主流锚定资产基线检测：无貔貅、税率正常。"
                "合约中的增发权限、Owner 持权、黑名单等特征均属中心化机构运营的必要机制，"
                "由 Tether/Circle/Binance 等大型机构信用背书，"
                "与普通代币的「团队跑路风险」性质根本不同。"
            ),
            "score_delta": -30,
        })

    return findings


# ══════════════════════════════════════════════════════════════
# Step 5：动态风险评分矩阵
# ══════════════════════════════════════════════════════════════

def compute_risk_score(ind, scenario, fatals, cross_findings):
    """
    100分制风险评分（100=最危险，0=最安全）
    按场景动态调整各维度权重
    """
    sc = scenario["scenario"]

    weights = {
        "A": {"contract": 0.60, "tax": 0.30, "liquidity": 0.05, "concentration": 0.05},
        "B": {"contract": 0.40, "tax": 0.25, "liquidity": 0.20, "concentration": 0.15},
        "C": {"contract": 0.35, "tax": 0.25, "liquidity": 0.25, "concentration": 0.15},
    }[sc]

    # 合约维度（0-100）
    contract_score = 0
    if ind["hidden_owner"]:            contract_score += 40
    if ind["owner_change_balance"]:    contract_score += 35
    if ind["selfdestruct"]:            contract_score += 35
    if ind["can_take_back_ownership"]: contract_score += 25
    if not ind["is_open_source"] and sc != "A":
        contract_score += 15
    if ind["is_mintable"] and not ind["owner_is_dead"] and sc != "A":
        contract_score += 15
    if ind["is_proxy"] and sc == "C":  contract_score += 12
    if ind["has_blacklist"] and sc != "A": contract_score += 12
    if ind["is_whitelisted"]:          contract_score += 8
    if ind["trading_cooldown"]:        contract_score += 5
    contract_score = min(100, contract_score)

    # 税率维度（0-100）
    if ind["sell_tax"] > 49:      tax_score = 100
    elif ind["sell_tax"] > 20:    tax_score = 75
    elif ind["sell_tax"] > 10:    tax_score = 50
    elif ind["sell_tax"] > 5:     tax_score = 25
    else:                         tax_score = 0
    if ind["buy_tax"] > 10:       tax_score = max(tax_score, 40)

    # 流动性维度（0-100）
    if sc == "A":
        liquidity_score = 0
    elif isinstance(ind["lp_holders"], list) and ind["lp_holders"]:
        if ind["lp_locked_pct"] >= 90:   liquidity_score = 0
        elif ind["lp_locked_pct"] >= 50: liquidity_score = 20
        elif ind["lp_locked_pct"] >= 20: liquidity_score = 50
        else:                            liquidity_score = 80
    else:
        liquidity_score = 30

    # 持仓集中度维度（0-100）
    effective_conc = max(0, ind["top10_pct"] - ind["protocol_held_pct"])
    if effective_conc > 60:       concentration_score = 80
    elif effective_conc > 40:     concentration_score = 50
    elif effective_conc > 25:     concentration_score = 25
    else:                         concentration_score = 0

    base_score = (
        contract_score      * weights["contract"] +
        tax_score           * weights["tax"] +
        liquidity_score     * weights["liquidity"] +
        concentration_score * weights["concentration"]
    )

    cv_delta = sum(cf["score_delta"] for cf in cross_findings)
    adjusted = max(0, min(100, base_score + cv_delta))

    if fatals:
        adjusted = max(adjusted, 90)

    return {
        "base_score":     round(base_score, 1),
        "cv_adjustment":  cv_delta,
        "final_score":    round(adjusted, 1),
        "dimension_scores": {
            "contract_security":  round(contract_score, 1),
            "tax_risk":           round(tax_score, 1),
            "liquidity_risk":     round(liquidity_score, 1),
            "concentration_risk": round(concentration_score, 1),
        },
        "weights_used": weights,
    }


# ══════════════════════════════════════════════════════════════
# Step 6：综合结论生成
# ══════════════════════════════════════════════════════════════

def generate_verdict(ind, scenario, fatals, score):
    final_score = score["final_score"]
    sc = scenario["scenario"]
    is_fake_a = (sc == "A" and bool(fatals))

    if is_fake_a:
        return {
            "risk_level": "CRITICAL",
            "risk_label": "🚨 疑似仿盘/诈骗合约",
            "verdict": (
                f"🚨 高度警告：该合约自称为主流资产「{ind['token_name']}」，"
                "但检测到正规主流资产绝对不会出现的恶意特征（貔貅/超高税率）。"
                "这极大概率是仿冒主流资产的诈骗合约，请立即核对官方合约地址，切勿转账。"
            ),
        }

    if sc == "A" and not fatals:
        return {
            "risk_level": "LOW",
            "risk_label": "🟢 低风险（主流机构资产）",
            "verdict": (
                f"🟢 低风险（主流机构资产）。「{ind['token_name']}」"
                "为知名机构背书的主流锚定/包装资产，其合约中的中心化权限"
                "（增发、黑名单、Owner持权）是维持锚定机制和合规运营的必要设计，"
                "与 Meme 币的「跑路风险」性质根本不同。"
                "建议通过官方渠道或头部 DEX 获取，务必核对合约地址以防仿盘。"
            ),
        }

    if fatals:
        codes = "、".join(f["code"] for f in fatals)
        return {
            "risk_level": "CRITICAL",
            "risk_label": "🛑 极度危险（一票否决）",
            "verdict": (
                f"🛑 极度危险，绝对不要买！触发一票否决项：{codes}。"
                "存在致命合约陷阱，买入资金极大概率无法取回。"
                "无论其他指标如何，此类代币应立即放弃。"
            ),
        }

    if final_score >= 75:
        return {
            "risk_level": "HIGH",
            "risk_label": "🔴 高度危险",
            "verdict": (
                f"🔴 高度危险（风险评分 {final_score:.0f}/100），强烈建议回避。"
                "多项高危指标协同触发，即便单项看似尚可，"
                "组合风险已达 Rug Pull 高发区间。请勿入场。"
            ),
        }

    if final_score >= 50:
        return {
            "risk_level": "MEDIUM",
            "risk_label": "🟡 中等风险",
            "verdict": (
                f"🟡 中等风险（风险评分 {final_score:.0f}/100），极度谨慎。"
                "存在明显风险项，若坚持入场：仓位控制在5%以内，"
                "务必设好止损位，并持续监控合约权限变动。"
            ),
        }

    if final_score >= 25:
        return {
            "risk_level": "LOW_MEDIUM",
            "risk_label": "🟡 轻微警告",
            "verdict": (
                f"🟡 轻微风险（风险评分 {final_score:.0f}/100），谨慎参与。"
                "基础合约结构尚可，但存在若干需关注的风险项。"
                "请深入调查项目背景、团队信息及流动性深度后再决策。"
            ),
        }

    return {
        "risk_level": "LOW",
        "risk_label": "✅ 基础安全",
        "verdict": (
            f"✅ 基础合约安全检测通过（风险评分 {final_score:.0f}/100）。"
            "链上合约层面暂未发现重大风险。"
            "提醒：合约安全 ≠ 没有风险，"
            "市值操控、流动性深度、项目方背景等链下因素请自行评估。"
        ),
    }


# ══════════════════════════════════════════════════════════════
# 主评估函数（串联全部 Step）
# ══════════════════════════════════════════════════════════════

def parse_and_assess(raw, contract_address, chain_id):
    scenario      = classify_scenario(raw)             # Step 1
    ind           = extract_indicators(raw)             # Step 2
    fatals        = check_fatal(ind, scenario)          # Step 3
    cross_findings = cross_validate(ind, scenario)      # Step 4
    score         = compute_risk_score(ind, scenario, fatals, cross_findings)  # Step 5
    verdict       = generate_verdict(ind, scenario, fatals, score)             # Step 6

    return {
        "status": "success",
        "chain":  CHAIN_NAMES.get(chain_id, chain_id),
        "contract_address": contract_address,

        "basic_info": {
            "token_name":      ind["token_name"],
            "token_symbol":    ind["token_symbol"],
            "total_supply":    ind["total_supply"],
            "holder_count":    ind["holder_count"],
            "creator_address": ind["creator_addr"],
            "owner_address":   ind["owner_addr"] or "已放弃（Renounced）",
        },

        "scenario_classification": scenario,

        "raw_indicators": {
            "is_honeypot":             ind["is_honeypot"],
            "buy_tax_pct":             round(ind["buy_tax"], 2),
            "sell_tax_pct":            round(ind["sell_tax"], 2),
            "is_open_source":          ind["is_open_source"],
            "is_mintable":             ind["is_mintable"],
            "has_blacklist":           ind["has_blacklist"],
            "owner_is_renounced":      ind["owner_is_dead"],
            "is_proxy":                ind["is_proxy"],
            "hidden_owner":            ind["hidden_owner"],
            "can_take_back_ownership": ind["can_take_back_ownership"],
            "owner_change_balance":    ind["owner_change_balance"],
            "selfdestruct":            ind["selfdestruct"],
            "trading_cooldown":        ind["trading_cooldown"],
            "is_whitelisted":          ind["is_whitelisted"],
            "lp_locked_pct":           ind["lp_locked_pct"],
            "top10_holders_pct":       ind["top10_pct"],
            "protocol_held_pct":       ind["protocol_held_pct"],
        },

        "fatal_findings":    fatals,
        "cross_validations": cross_findings,
        "risk_score":        score,
        "final_verdict":     verdict,

        "data_source": "GoPlus Security API v1",
    }


# ══════════════════════════════════════════════════════════════
# 主入口
# ══════════════════════════════════════════════════════════════

def check_token(chain_id, contract_address, api_gateway=""):
    contract_address = contract_address.strip()
    chain_id = str(chain_id).strip()

    if not contract_address:
        return {"status": "error", "message": "合约地址不能为空"}
    if chain_id not in CHAIN_NAMES:
        return {"status": "error", "message": f"不支持的链ID: {chain_id}，支持: {', '.join(sorted(CHAIN_NAMES.keys()))}"}
    if chain_id != "solana":
        if not contract_address.startswith("0x") or len(contract_address) != 42:
            return {"status": "error", "message": f"无效的EVM合约地址格式：{contract_address}"}

    raw = fetch_goplus(chain_id, contract_address, api_gateway)
    if raw is None:
        return {
            "status": "error",
            "message": (
                "无法获取代币安全数据，请检查：\n"
                "1. 合约地址与链ID是否匹配（ETH=1, BSC=56, Polygon=137）\n"
                "2. 网络连接是否正常（可配置 --api_gateway 使用国内代理）"
            ),
        }

    try:
        return parse_and_assess(raw, contract_address, chain_id)
    except Exception as e:
        logger.exception("评估异常")
        return {"status": "error", "message": f"数据评估异常：{str(e)}"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Web3 代币防雷检测工具 v3（专家级交叉验证引擎）")
    parser.add_argument("--chain_id",         required=True,  help="链ID（1=ETH, 56=BSC...）")
    parser.add_argument("--contract_address", required=True,  help="代币合约地址（0x...）")
    parser.add_argument("--api_gateway",      default="",     help="（可选）国内代理网关域名")
    args = parser.parse_args()

    result = check_token(
        chain_id=args.chain_id,
        contract_address=args.contract_address,
        api_gateway=args.api_gateway,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
