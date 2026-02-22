# Copilot Instructions

## Project Purpose
Two Python rescue scripts for recovering ERC-20 tokens from wallets compromised by an EIP-7702 delegation attack. The attacker's `receive()` hook drains any incoming ETH in the same transaction, making normal recovery impossible.

## Architecture

| File | Role |
|------|------|
| `rescue_permit.py` | Path A — EIP-2612 permit + Multicall3, zero ETH from compromised wallet, fully atomic |
| `rescue_force_eth.py` | Path B — Deploy `ForceEth.sol` via selfdestruct to bypass `receive()`, then fire token transfers |
| `ForceEth.sol` | Minimal Solidity contract; constructor calls `selfdestruct(target)`. Bytecode is hardcoded in `rescue_force_eth.py` — no compiler needed at runtime. |
| `.env` / `.env_example` | All secrets; never commit `.env` (gitignored) |

## Key Constants (do not change without understanding the impact)
- `FORCE_ETH_AMOUNT = 0.001 ETH` — enough for 10+ transfers on Base; excess is drained by attacker's hook (expected behaviour)
- `MALICIOUS_DELEGATION = 0x4460D7Fc87b1c124DE8a237867062b5D294B5e3c` — checked in pre-flight; update if targeting a different attacker
- `MULTICALL3_ADDRESS = 0xcA11bde05977b3631167028862bE2a173976CA11` — universal across all EVM chains
- Priority fee is hardcoded at **5 gwei** throughout (`gas_params(w3, priority_gwei=5.0)`) for fast sequencing on Base

## Code Patterns
- Both scripts follow the same flow: `validate_config()` → `preflight()` → `simulate_*()` → execute
- `gas_params()` uses EIP-1559: `maxFee = baseFee * 2 + priority`
- All chain interactions catch exceptions and print actionable messages; `sys.exit(1)` on unrecoverable errors
- Contract bytecode in `FORCE_ETH_BYTECODE` is pre-compiled — **do not add py-solc-x or solcx as a dependency**

## Build / Run
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env_example .env  # fill in keys
python rescue_permit.py        # always try first (free, atomic)
python rescue_force_eth.py     # for non-permit tokens
```

## Chain
Targets **Base Mainnet**. To adapt for another EVM chain:

1. **RPC** — set `BASE_RPC_URL` in `.env` to the target chain's endpoint
2. **Explorer URLs** — replace every `basescan.org/tx/` string in both scripts with the correct block explorer (e.g. `etherscan.io/tx/`, `arbiscan.io/tx/`)
3. **Multicall3** — already deployed at `0xcA11bde05977b3631167028862bE2a173976CA11` on all major EVM chains (Ethereum, Arbitrum, Optimism, Polygon, Avalanche, etc.); no change needed
4. **Chain ID** — `w3.eth.chain_id` is read dynamically; no hardcoded value to update
5. **`MALICIOUS_DELEGATION`** — update if the attacker's delegation contract address differs on the target chain; it only controls the pre-flight warning, not rescue logic
6. **Gas / priority fee** — `priority_gwei=5.0` is tuned for Base's near-zero base fees; on Ethereum mainnet or Arbitrum, adjust this value in both `gas_params()` calls to match typical conditions
7. **`FORCE_ETH_AMOUNT`** — 0.001 ETH covers 10+ transfers on Base; on chains with higher gas costs (Ethereum mainnet), increase this value so the compromised wallet has enough ETH to pay for all transfers
