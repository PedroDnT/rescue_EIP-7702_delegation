# EVM Wallet Rescue — EIP-7702 Delegation Attack Recovery

> **Battle-tested on Base Mainnet, February 2026** — successfully rescued 5,205 RNBW tokens from an active EIP-7702 delegation attack.

Two Python scripts that recover ERC-20 tokens from wallets compromised by an **EIP-7702 delegation attack**, where a malicious smart contract drains any ETH the instant it arrives — making every conventional recovery attempt impossible.

---

## The Attack

**EIP-7702** (introduced in Ethereum's Pectra upgrade) lets an EOA (regular wallet) delegate execution to a smart contract by setting bytecode with the prefix `0xef0100`. If a user is tricked into signing a malicious delegation, the attacker's contract becomes the wallet's code.

A typical attack contract implements a `receive()` hook that immediately forwards all incoming ETH to the attacker **in the same transaction**. There is zero timing window to react:

```
You send 0.001 ETH to your wallet  →  attacker gets 0.001 ETH
                                        (same tx, atomic)
```

The tokens remain in the wallet because ERC-20 balances are stored in the token contract's mapping — not in the wallet itself. But you can't move them without ETH for gas. And you can't get ETH in without it being stolen. Classic catch-22.

---

## Two Recovery Paths

### Path A — `rescue_permit.py` ✅ Free, atomic, preferred

For tokens that implement **EIP-2612 permit** (most modern OpenZeppelin-based ERC-20s).

The compromised wallet signs a **permit** entirely off-chain — no gas, no on-chain transaction. A clean sponsor wallet then calls `Multicall3.aggregate3()` with two calls bundled atomically:

1. `token.permit(owner, sponsor, amount, deadline, v, r, s)` — grants approval
2. `token.transferFrom(owner, recipient, amount)` — moves tokens

The compromised wallet **never appears on-chain**. The malicious `receive()` hook is never triggered. No race condition.

**Cost:** ~0.002 ETH in gas from the sponsor wallet.

---

### Path B — `rescue_force_eth.py` ⚡ For non-permit tokens

For tokens that do **not** support permit (e.g. RNBW, legacy ERC-20s).

The script deploys a tiny `ForceEth` contract pre-loaded with ETH. The constructor immediately calls `selfdestruct(compromisedWallet)`.

**Why selfdestruct bypasses `receive()`:**

> `selfdestruct` transfers ETH at the EVM state level — it's a direct balance credit, not a `CALL`. No `CALL` means no `receive()` or fallback hook fires on the recipient. This is defined in the Yellow Paper and unchanged by EIP-6780 (Dencun), which only affects whether the contract itself is deleted — ETH transfer always works.

ETH arrives silently. Token transfers fire immediately afterwards. This is a **race** (not atomic), but the window is tight and predictable.

**Cost:** Sponsor needs ~0.003 ETH (0.001 ETH force-sent + gas for deployment + transfers). Any leftover ETH in the compromised wallet will be drained by the attacker's hook — this is expected and harmless once the tokens are gone.

---

## Prerequisites

- Python 3.9+
- A **clean sponsor wallet** with enough ETH (see costs above)
- Private keys for both the compromised wallet and the sponsor
- A Base-compatible RPC endpoint (Alchemy or Infura recommended over the public endpoint)

> **Apple Silicon (M-series) Mac:** `py-solc-x` is not a dependency. No Solidity compiler is needed — the `ForceEth` bytecode is pre-compiled and hardcoded in the script.

---

## Setup

```bash
git clone https://github.com/yourname/rescue_EIP-7702_delegation
cd rescue_EIP-7702_delegation

python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env_example .env
# Edit .env with your values
```

---

## Configuration

Edit `.env` (copy from `.env_example`):

| Key | Description |
|-----|-------------|
| `BASE_RPC_URL` | Base RPC endpoint — use Alchemy/Infura for reliability |
| `PRIVATE_KEY_EXECUTOR` | Private key of the **compromised** wallet |
| `PRIVATE_KEY_SPONSOR` | Private key of a **clean, funded** wallet |
| `RECIPIENT` | Safe destination address — rescued tokens go here |
| `TOKEN_ADDRESSES` | Comma-separated ERC-20 contract addresses to rescue |

---

## Usage

```bash
# Step 1: Always try permit first — free, atomic, no risk
python rescue_permit.py

# Step 2: For any tokens permit couldn't handle
python rescue_force_eth.py
```
Both scripts follow the same safe sequence:

1. **Validate config** — checks all `.env` values before touching the network
2. **Pre-flight checks** — confirms delegation is active, reads token balances, verifies sponsor ETH
3. **Simulate** — runs every transaction through `eth_call` first; any failure is caught before a single wei is spent
4. **Execute** — sends real transactions only if all simulations pass
5. **Report** — prints block explorer links and a final success/failure summary

---

## Example Output

Actual terminal output from the successful rescue run on Base Mainnet:

```
========================================================
  FORCE-ETH RESCUE — selfdestruct bypass + rapid transfer
========================================================

Compromised wallet : 0x81eA9Fe692A2c4e86Ad1079B6C6018b83DD65CFe
Sponsor wallet     : 0x5683d78d50F8D2dDae6B0d44c1d2d9dd55B86b48
Recipient          : 0x108646E879F5a7ED4E5e4fbDdd9F765A8c3E9537
ETH to force-send  : 0.001 ETH

── Pre-flight checks ──────────────────────────────────
  ⚠️  EIP-7702 delegation ACTIVE → 0x4460d7fc87b1c124de8a237867062b5d294b5e3c
  ⚠️  Malicious contract confirmed. Attacker can drain ERC-20s at any time.

  Checking 1 token(s)...
  ✅ RNBW: 5205.749533 (0xa53887F7e7c1bf5010b8627F1C1ba94fE7a5d6E0)

  Sponsor ETH: 0.005 ETH (need ~0.003 ETH)

  All checks passed. Ready to rescue 1 token(s).

── Simulating transfers (eth_call) ────────────────────
  ✅ RNBW: simulation OK (5205.749533 will transfer)

── Step 1: Force ETH via selfdestruct ─────────────────
  Deploying ForceEth → https://basescan.org/tx/d60d9bea7adfa5193227eaf8624f3990e5493c854135cd554e2ac3e875d0a99c
  ✅ ETH landed silently: 0.001 ETH in compromised wallet

── Step 2: Fire 1 transfer(s) ──────────────────────────
  Broadcasting 1 transaction(s)...
  RNBW → https://basescan.org/tx/735cb06d67689790a20fe31f92cde136f209e729cc26db5127bf637c30e14f0f

  Waiting for confirmations...
  ✅ 5205.749533 RNBW → 0x108646E879F5a7ED4E5e4fbDdd9F765A8c3E9537

========================================================
  Result: 1/1 tokens rescued

  NOTE: 0.000766606522941204 ETH remains in compromised wallet.
  The attacker's receive() will drain it on the next normal interaction.
  This is expected — the ETH served its purpose.
========================================================
```

---

## Adapting for Other Chains

The scripts target **Base Mainnet** but work on any EVM chain where Multicall3 is available:

1. Set `BASE_RPC_URL` in `.env` to the target chain's RPC
2. Replace the `basescan.org` URL strings in both scripts with the correct block explorer
3. Multicall3 is already deployed at `0xcA11bde05977b3631167028862bE2a173976CA11` on all major EVM chains

If the malicious delegation contract address is different from `0x4460D7Fc87b1c124DE8a237867062b5D294B5e3c`, update `MALICIOUS_DELEGATION` in the script — it's only used for the pre-flight warning, not for rescue logic.

---

## ⚠️ Private Key Security & Disposal

**These scripts require you to put private keys into a `.env` file on your machine. Understand the risks before proceeding.**

### The compromised wallet key

This wallet's security is already broken — the attacker has effective control via the EIP-7702 delegation. You are not making anything worse by exposing this key locally. Once the rescue is complete, **treat this private key as permanently burned**:

- Do not use this wallet for anything ever again
- Do not send new funds to it
- Revoke the EIP-7702 delegation (see below) if you want a clean slate, then still migrate to a fresh wallet

### The sponsor wallet key

This is a clean wallet you control. Handle its key with care:

- Use a **dedicated throwaway wallet** funded with just enough ETH for the operation — not your main hardware wallet or any wallet holding significant funds
- After the rescue is complete, **delete the `.env` file** immediately:
  ```bash
  rm .env
  ```
- Transfer any remaining ETH out of the sponsor wallet to a wallet whose key was never stored on disk in plaintext
- Do not reuse the sponsor wallet for anything sensitive

### After the rescue: revoke the delegation

The EIP-7702 delegation remains active until you explicitly revoke it. To revoke, sign a new EIP-7702 authorisation pointing to the zero address using a tool that supports EIP-7702 (e.g. a recent version of `cast` from Foundry):

```bash
# Foundry / cast (requires Pectra-compatible RPC)
cast send --auth 0x0000000000000000000000000000000000000000 \
  --private-key <COMPROMISED_KEY> \
  <COMPROMISED_ADDRESS>
```

Once revoked, the wallet behaves as a normal EOA again.

### General rules

- Never commit `.env` — it is gitignored by default; double-check with `git status` before every push
- Run these scripts on a machine you trust and own; do not use a shared or cloud VM
- `rescue_permit.py` is fully atomic and front-run safe
- `rescue_force_eth.py` has a small race window — use a reliable RPC, ideally run off-peak

---

## Files

| File | Purpose |
|------|---------|
| `rescue_permit.py` | Path A — EIP-2612 permit + Multicall3 atomic rescue |
| `rescue_force_eth.py` | Path B — ForceEth selfdestruct + rapid transfer rescue |
| `ForceEth.sol` | Solidity source of the force-send contract (reference only) |
| `.env_example` | Configuration template |
| `requirements.txt` | Python dependencies (`web3`, `eth-account`, `python-dotenv`) |

---

## Real Incident

The compromised wallet had an active EIP-7702 delegation to `0x4460D7Fc87b1c124DE8a237867062b5D294B5e3c`.

`rescue_permit.py` correctly identified that RNBW does not support EIP-2612 permit and directed to Path B.

`rescue_force_eth.py` then:
1. Deployed `ForceEth` with 0.001 ETH → `selfdestruct` credited ETH silently, bypassing `receive()`
2. Fired `transfer()` for 5,205.749533 RNBW → landed safely at the recipient
3. Remaining ~0.00077 ETH was subsequently drained by the hook — expected and harmless
