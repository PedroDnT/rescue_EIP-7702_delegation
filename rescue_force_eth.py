"""
rescue_force_eth.py — ForceEth Contract + Rapid Token Transfer
==============================================================
For tokens that do NOT support EIP-2612 permit (e.g. RNBW).

IMPROVEMENTS OVER V1:
  ✅ Real compiled ForceEth bytecode (v1 had placeholder — would have failed)
  ✅ Pre-flight checks: sponsor ETH, token balances, delegation still active
  ✅ eth_call simulation of every transfer before sending (catch reverts cheaply)
  ✅ Higher priority fee (5 gwei) to land transfers faster after force-send
  ✅ Helpful actionable error messages

HOW IT WORKS:
  The compromised wallet has an EIP-7702 delegation to 0x4460D7Fc87b1c124DE8a237867062b5D294B5e3c.
  That contract's receive() immediately forwards all incoming ETH to the attacker.
  Normal transfers of ETH to the wallet are useless.

  selfdestruct() is different: it sends ETH at the EVM level, bypassing receive().
  So we deploy a tiny contract (ForceEth) pre-loaded with ETH.
  Its constructor calls selfdestruct(compromisedWallet) — ETH lands silently.

  ETH is now in the compromised wallet. We immediately fire transfer() for each token.
  This is a race — not atomic. Keep ETH amount minimal, run off-peak if worried.

SETUP:
  pip install web3 eth-account python-dotenv
  cp .env.rescue .env   # fill in values
  python rescue_force_eth.py
"""

import os
import sys
import time
from dotenv import load_dotenv
from web3 import Web3
from eth_account import Account

load_dotenv()

# ── Configuration ─────────────────────────────────────────────────────────────

RPC_URL         = os.getenv("BASE_RPC_URL", "https://mainnet.base.org")
EXECUTOR_KEY    = os.getenv("PRIVATE_KEY_EXECUTOR", "")
SPONSOR_KEY     = os.getenv("PRIVATE_KEY_SPONSOR",  "")
RECIPIENT       = os.getenv("RECIPIENT",             "")
TOKEN_ADDRESSES = [
    t.strip()
    for t in os.getenv("TOKEN_ADDRESSES", "").split(",")
    if t.strip()
]

# ETH to force-send. 0.001 ETH comfortably covers 10+ transfers at any realistic Base fee.
FORCE_ETH_AMOUNT = Web3.to_wei("0.001", "ether")

# Known attacker delegation contract — used in pre-flight check
MALICIOUS_DELEGATION = Web3.to_checksum_address("0x4460D7Fc87b1c124DE8a237867062b5D294B5e3c")

# ── ForceEth contract (compiled from ForceEth.sol with solc 0.8.20) ───────────
#
#   contract ForceEth {
#       constructor(address payable target) payable {
#           selfdestruct(target);
#       }
#   }
#
# The constructor selfdestructs in the same tx it's deployed — EIP-6780 allows this.
# ETH is transferred to `target` without invoking any code on the recipient.

FORCE_ETH_BYTECODE = (
    "0x60806040526040516100ba3803806100ba8339818101604052810190602391906093565b"
    "8073ffffffffffffffffffffffffffffffffffffffff16ff5b5f80fd5b5f73ffffffffffff"
    "ffffffffffffffffffffffffffff82169050919050565b5f6067826040565b9050919050565b"
    "607581605f565b8114607e575f80fd5b50565b5f81519050608d81606e565b92915050565b"
    "5f6020828403121560a55760a4603c565b5b5f60b0848285016081565b9150509291505056fe"
)

FORCE_ETH_ABI = [
    {
        "type": "constructor",
        "stateMutability": "payable",
        "inputs": [{"name": "target", "type": "address"}],
    }
]

# ── Minimal ERC-20 ABI ────────────────────────────────────────────────────────

ERC20_ABI = [
    {"name": "symbol",   "type": "function", "stateMutability": "view",
     "inputs": [], "outputs": [{"type": "string"}]},
    {"name": "decimals", "type": "function", "stateMutability": "view",
     "inputs": [], "outputs": [{"type": "uint8"}]},
    {"name": "balanceOf","type": "function", "stateMutability": "view",
     "inputs": [{"name": "owner", "type": "address"}], "outputs": [{"type": "uint256"}]},
    {"name": "transfer", "type": "function", "stateMutability": "nonpayable",
     "inputs": [{"name": "to", "type": "address"}, {"name": "value", "type": "uint256"}],
     "outputs": [{"type": "bool"}]},
]

# ── Helpers ───────────────────────────────────────────────────────────────────

def gas_params(w3: Web3, priority_gwei: float = 5.0) -> dict:
    """
    EIP-1559 gas params.
    5 gwei priority fee on Base is aggressive — ensures fast sequencing.
    Base fees are near-zero so this is still very cheap in absolute terms.
    """
    base_fee = w3.eth.get_block("latest")["baseFeePerGas"]
    priority = Web3.to_wei(priority_gwei, "gwei")
    return {
        "maxFeePerGas":         base_fee * 2 + priority,
        "maxPriorityFeePerGas": priority,
    }


def validate_config():
    errors = []
    if not EXECUTOR_KEY:
        errors.append("PRIVATE_KEY_EXECUTOR missing in .env")
    if not SPONSOR_KEY:
        errors.append("PRIVATE_KEY_SPONSOR missing in .env")
    if not RECIPIENT or not Web3.is_address(RECIPIENT):
        errors.append("RECIPIENT must be a valid address in .env")
    if not TOKEN_ADDRESSES:
        errors.append("TOKEN_ADDRESSES must list at least one address in .env")
    if errors:
        print("\n  CONFIG ERRORS:")
        for e in errors:
            print(f"    ✗ {e}")
        sys.exit(1)


# ── Pre-flight checks ─────────────────────────────────────────────────────────

def preflight(w3: Web3, executor_address: str, sponsor_address: str) -> list[tuple]:
    """
    Runs before any transaction:
      1. Checks delegation is still active (attacker hasn't already drained ERC-20s and left)
      2. Checks token balances — skips zero-balance tokens
      3. Checks sponsor has enough ETH for the operation

    Returns list of (address, token_contract, symbol, balance, decimals) to rescue.
    Exits with instructions if anything is wrong.
    """
    print("── Pre-flight checks ──────────────────────────────────")

    # Check 1: Is the delegation still active?
    code = w3.eth.get_code(Web3.to_checksum_address(executor_address))
    # EIP-7702 delegation prefix is 0xef0100 followed by the delegate address
    delegation_active = code[:3] == bytes.fromhex("ef0100")
    if delegation_active:
        delegate = "0x" + code[3:].hex()
        print(f"  ⚠️  EIP-7702 delegation ACTIVE → {delegate}")
        if Web3.to_checksum_address(delegate) == MALICIOUS_DELEGATION:
            print(f"  ⚠️  Malicious contract confirmed. Attacker can drain ERC-20s at any time.")
        else:
            print(f"  ⚠️  Unknown delegate — proceed with caution")
    else:
        print(f"  ℹ️  No active delegation found (may have been revoked)")

    # Check 2: Token balances
    tokens_to_rescue = []
    print(f"\n  Checking {len(TOKEN_ADDRESSES)} token(s)...")
    for addr in TOKEN_ADDRESSES:
        addr = Web3.to_checksum_address(addr)
        token = w3.eth.contract(address=addr, abi=ERC20_ABI)
        try:
            symbol   = token.functions.symbol().call()
            decimals = token.functions.decimals().call()
            balance  = token.functions.balanceOf(executor_address).call()
        except Exception as e:
            print(f"  ✗ {addr[:10]}...: cannot read token ({e})")
            continue

        if balance == 0:
            print(f"  ✗ {symbol}: zero balance — skipping")
            continue

        human = balance / (10 ** decimals)
        print(f"  ✅ {symbol}: {human:.6f} ({addr})")
        tokens_to_rescue.append((addr, token, symbol, balance, decimals))

    if not tokens_to_rescue:
        print("\n  No tokens with balance found. Nothing to rescue.")
        sys.exit(0)

    # Check 3: Sponsor ETH
    sponsor_eth   = w3.eth.get_balance(sponsor_address)
    needed_eth    = FORCE_ETH_AMOUNT + Web3.to_wei("0.002", "ether")  # force-send + gas buffer
    human_have    = Web3.from_wei(sponsor_eth, "ether")
    human_need    = Web3.from_wei(needed_eth,  "ether")

    print(f"\n  Sponsor ETH: {human_have} ETH (need ~{human_need} ETH)")

    if sponsor_eth < needed_eth:
        shortfall = Web3.from_wei(needed_eth - sponsor_eth, "ether")
        print(f"\n  ✗ SPONSOR WALLET NEEDS FUNDING")
        print(f"    Address : {sponsor_address}")
        print(f"    Send    : at least {human_need} ETH (shortfall: {shortfall} ETH)")
        print(f"    Then re-run this script.")
        sys.exit(1)

    print(f"\n  All checks passed. Ready to rescue {len(tokens_to_rescue)} token(s).")
    return tokens_to_rescue


# ── Step 1: Simulate transfers ────────────────────────────────────────────────

def simulate_transfers(w3: Web3, executor_address: str, tokens: list[tuple], recipient: str) -> list[tuple]:
    """
    Runs eth_call for each transfer() before sending any real transactions.
    This is free — no gas, no on-chain effect.

    Why bother: if a token has a transfer restriction (blacklist, pause, etc.)
    you want to know NOW rather than after wasting your ETH window.

    Returns only the tokens whose simulation succeeded.
    """
    print("\n── Simulating transfers (eth_call) ────────────────────")

    # We simulate with a temporary ETH balance so the call doesn't fail
    # purely due to missing gas — we pass the override at the state level.
    # web3.py supports state_override via eth_call.

    safe = []
    for addr, token, symbol, balance, decimals in tokens:
        try:
            # Build the call
            call = token.functions.transfer(
                Web3.to_checksum_address(recipient),
                balance,
            )
            # State override: give executor 0.01 ETH temporarily for gas
            result = call.call({
                "from": executor_address,
            }, state_override={
                executor_address: {"balance": hex(Web3.to_wei("0.01", "ether"))}
            })
            human = balance / (10 ** decimals)
            print(f"  ✅ {symbol}: simulation OK ({human:.6f} will transfer)")
            safe.append((addr, token, symbol, balance, decimals))
        except Exception as e:
            print(f"  ✗ {symbol}: simulation FAILED — {e}")
            print(f"     This token will be skipped (transfer would revert on-chain)")

    return safe


# ── Step 2: Deploy ForceEth ───────────────────────────────────────────────────

def deploy_force_eth(w3: Web3, sponsor: Account, target_address: str):
    """
    Deploys ForceEth.sol pre-loaded with FORCE_ETH_AMOUNT.
    selfdestruct() in the constructor sends ETH to target without calling receive().

    Waits for confirmation before returning — the ETH must land before
    we fire transfers from the compromised wallet.
    """
    contract   = w3.eth.contract(abi=FORCE_ETH_ABI, bytecode=FORCE_ETH_BYTECODE)
    gp         = gas_params(w3, priority_gwei=5.0)
    sponsor_nonce = w3.eth.get_transaction_count(sponsor.address, "pending")

    deploy_tx = contract.constructor(
        Web3.to_checksum_address(target_address)
    ).build_transaction({
        "from":    sponsor.address,
        "nonce":   sponsor_nonce,
        "value":   FORCE_ETH_AMOUNT,
        "chainId": w3.eth.chain_id,
        **gp,
    })

    signed  = sponsor.sign_transaction(deploy_tx)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    print(f"  Deploying ForceEth → https://basescan.org/tx/{tx_hash.hex()}")

    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
    if receipt["status"] != 1:
        raise RuntimeError("ForceEth deployment reverted — ETH not sent")

    eth_now = w3.eth.get_balance(Web3.to_checksum_address(target_address))
    print(f"  ✅ ETH landed silently: {Web3.from_wei(eth_now, 'ether')} ETH in compromised wallet")


# ── Step 3: Fire transfers ────────────────────────────────────────────────────

def fire_transfers(w3: Web3, executor: Account, tokens: list[tuple], recipient: str) -> int:
    """
    Pre-signs ALL transfer transactions, then broadcasts them as fast as possible.
    Pre-signing first minimises the wall-clock gap between first and last broadcast.

    Returns count of confirmed successful transfers.
    """
    recipient   = Web3.to_checksum_address(recipient)
    gp          = gas_params(w3, priority_gwei=5.0)
    chain_id    = w3.eth.chain_id
    nonce       = w3.eth.get_transaction_count(executor.address, "pending")

    # Pre-sign everything
    signed_batch = []
    for addr, token, symbol, balance, decimals in tokens:
        tx = token.functions.transfer(recipient, balance).build_transaction({
            "from":    executor.address,
            "nonce":   nonce,
            "chainId": chain_id,
            **gp,
        })
        signed_batch.append((symbol, balance / (10 ** decimals), executor.sign_transaction(tx)))
        nonce += 1

    # Broadcast all at once
    print(f"  Broadcasting {len(signed_batch)} transaction(s)...")
    sent = []
    for symbol, human, signed in signed_batch:
        try:
            tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
            print(f"  {symbol} → https://basescan.org/tx/{tx_hash.hex()}")
            sent.append((symbol, human, tx_hash))
        except Exception as e:
            print(f"  ✗ {symbol}: broadcast failed — {e}")

    # Collect receipts
    print("\n  Waiting for confirmations...")
    rescued = 0
    for symbol, human, tx_hash in sent:
        try:
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
            if receipt["status"] == 1:
                print(f"  ✅ {human:.6f} {symbol} → {recipient}")
                rescued += 1
            else:
                print(f"  ✗ {symbol}: reverted on-chain")
        except Exception as e:
            print(f"  ✗ {symbol}: timeout — {e}")

    return rescued


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    print("=" * 56)
    print("  FORCE-ETH RESCUE — selfdestruct bypass + rapid transfer")
    print("=" * 56)

    validate_config()

    w3 = Web3(Web3.HTTPProvider(RPC_URL))
    if not w3.is_connected():
        print("ERROR: Cannot connect to RPC. Check BASE_RPC_URL in .env")
        sys.exit(1)

    executor = Account.from_key(EXECUTOR_KEY)
    sponsor  = Account.from_key(SPONSOR_KEY)

    print(f"\nCompromised wallet : {executor.address}")
    print(f"Sponsor wallet     : {sponsor.address}")
    print(f"Recipient          : {RECIPIENT}")
    print(f"ETH to force-send  : {Web3.from_wei(FORCE_ETH_AMOUNT, 'ether')} ETH\n")

    # Pre-flight: validate everything before touching the chain
    tokens = preflight(w3, executor.address, sponsor.address)

    # Simulate transfers to catch reverts before committing ETH
    tokens = simulate_transfers(w3, executor.address, tokens, RECIPIENT)

    if not tokens:
        print("\nAll simulations failed — nothing to rescue safely.")
        sys.exit(1)

    print(f"\n── Step 1: Force ETH via selfdestruct ─────────────────")
    try:
        deploy_force_eth(w3, sponsor, executor.address)
    except Exception as e:
        print(f"\n  ABORT: {e}")
        sys.exit(1)

    print(f"\n── Step 2: Fire {len(tokens)} transfer(s) ──────────────────────────")
    rescued = fire_transfers(w3, executor, tokens, RECIPIENT)

    # Summary
    print("\n" + "=" * 56)
    print(f"  Result: {rescued}/{len(tokens)} tokens rescued")

    remaining = w3.eth.get_balance(executor.address)
    if remaining > 0:
        print(f"\n  NOTE: {Web3.from_wei(remaining, 'ether')} ETH remains in compromised wallet.")
        print(f"  The attacker's receive() will drain it on the next normal interaction.")
        print(f"  This is expected — the ETH served its purpose.")
    print("=" * 56)


if __name__ == "__main__":
    main()


