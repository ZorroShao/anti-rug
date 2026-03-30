# Anti-Rug Token Security Checker

Web3 代币防雷安全检测工具，专为中国大陆用户设计。基于 GoPlus Security API，提供专家级的代币合约安全分析。

## 功能特性

- 🔍 **多链支持**：Ethereum、BSC、Polygon、Arbitrum、Base、Optimism、Solana 等主流链
- 🧠 **专家级分析**：场景分类 → 一票否决 → 交叉验证 → 动态评分的完整分析流程
- 📊 **智能分流**：自动识别主流锚定资产（USDT/USDC/WETH等）和社区代币，应用不同评估标准
- ⚡ **交叉验证引擎**：不逐条机械输出指标，而是对指标间关系进行联动推理
- 🌐 **大陆网络优化**：内置多节点回退机制，适应中国大陆网络环境

## 安装

```bash
git clone https://github.com/ZorroShao/anti-rug.git
cd anti-rug
pip install requests
```

## 使用方法

### 基础检测

```bash
python scripts/check_token.py --chain_id 56 --contract_address 0x...
```

### 链ID对照表

| 链 | ID |
|---|---|
| Ethereum | 1 |
| BSC | 56 |
| Polygon | 137 |
| Arbitrum | 42161 |
| Base | 8453 |
| Optimism | 10 |
| Solana | solana |

### 使用国内代理（可选）

```bash
python scripts/check_token.py --chain_id 56 --contract_address 0x... --api_gateway https://your-proxy.com
```

## 输出示例

脚本返回结构化 JSON，包含：

- `scenario_classification` — 场景分类（A:主流锚定资产 / B:生态价值币 / C:Meme币）
- `fatal_findings` — 一票否决项列表
- `cross_validations` — 交叉验证联动结论
- `risk_score` — 动态评分矩阵（0-100分）
- `final_verdict` — 综合结论

## 评估逻辑

### 场景 A：主流锚定/稳定币
USDT、USDC、WETH、WBNB 等由机构背书的资产
- 增发权限、黑名单、Owner 持权均视为正常机制
- 核心关注：貔貅检测 + 税率异常（防仿盘）

### 场景 B：生态价值币
UNI、AXS 等有实际业务的项目代币
- 允许 Proxy + 财库集中
- 严查隐藏陷阱（selfdestruct、hidden_owner 等）

### 场景 C：Meme/土狗/未知
新发不知名代币
- 所有权限均视为潜在跑路工具
- 最严格的审查标准

## 核心安全指标

| 指标 | 说明 |
|---|---|
| 貔貅检测 | 是否可以正常卖出 |
| 买卖税率 | 超过 10% 需警惕 |
| 合约开源 | 未开源 = 黑箱风险 |
| 增发权限 | Mintable = 可随时印钞 |
| 黑名单 | 可封锁指定钱包 |
| Owner 权限 | 未放弃 = 可随时改规则 |
| LP 锁仓 | <50% 有跑路风险 |
| 持仓集中度 | >40% 庄家控盘风险 |

## 免责声明

本工具仅分析链上合约层安全，**不构成投资建议**。合约安全 ≠ 项目有价值，请自行评估流动性、团队背景、市场环境等风险。

## 许可证

MIT License - 详见 [LICENSE](LICENSE) 文件

## Maintainer
Antalpha AI Team

## 致谢

- 数据源：[GoPlus Security API](https://gopluslabs.io/)
- 设计灵感：TokenUnlocks、RugDoc
