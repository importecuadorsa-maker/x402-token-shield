# x402 Token Shield

**Deterministic Multi-Chain EVM (GoPlus) + Solana SPL (RugCheck) Token Honeypot, Rug-Risk & Malicious Address Pre-Trade Auditor (Paid Remote MCP + x402 v2 on Base Mainnet USDC)**

- **Live Base URL**: `https://x402-token-shield.xiaolin-tools.workers.dev`
- **Streamable HTTP MCP**: `https://x402-token-shield.xiaolin-tools.workers.dev/mcp`
- **Payment Rail**: Base Mainnet (`eip155:8453`) Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
- **Dual Facilitator Failover**: PayAI (`https://facilitator.payai.network`) -> Ultravioleta DAO (`https://facilitator.ultravioletadao.xyz`)
- **ERC-8004 On-Chain Identity**: Base Mainnet Agent `#1241949`

## Supported Chains
- **EVM**: Base (`8453`), Ethereum (`1`), Arbitrum (`42161`), Optimism (`10`), BNB Smart Chain (`56`), Polygon (`137`), Avalanche (`43114`), Linea (`59144`)
- **Solana**: SPL Token Mints (RugCheck + DexScreener liquidity cross-check)

## Endpoints & Pricing

| Endpoint | MCP Tool | Price (Base USDC) | Description |
| :--- | :--- | :---: | :--- |
| `GET /v1/token/ping?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `ping_token_status` | **FREE** | Quick multi-chain EVM token safety & tax ping via GoPlus |
| `GET /v1/token/evm-audit?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `audit_evm_token` | **$0.010** | Full multi-chain EVM honeypot, tax, ownership, concentration & DEX liquidity audit |
| `GET /v1/token/solana-audit?mint=So11111111111111111111111111111111111111112` | `audit_solana_token` | **$0.012** | Solana SPL RugCheck score, LP lock %, active danger/warn risks & DEX liquidity |
| `GET /v1/address/risk-check?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `check_address_risk` | **$0.015** | 19-vector GoPlus malicious, phishing, drainer & sanction screen |

## Compliance & Defensive Scope
Strictly read-only defensive pre-trade telemetry aggregated from public keyless GoPlus Security, Solana RugCheck, and DexScreener APIs. Not financial advice.
