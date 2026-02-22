"""
rescue_permit.py — EIP-2612 Permit-Based Token Rescue
======================================================
Zero ETH required from the compromised wallet.

IMPROVEMENTS OVER V1:
  ✅ Multicall3 batching — permit() + transferFrom() in ONE transaction
     (v1 sent them separately, leaving a front-run window between them)
  ✅ Pre-flight checks: delegation status, token balances
  ✅ eth_call simulation before sending
  ✅ 5 gwei priority fee for faster sequencing

HOW IT WORKS:
  EIP-2612 permit() lets the owner authorise a spender via an off-chain
  signature — no gas, no on-chain tx from the compromised wallet.

  The sponsor then calls Multicall3.aggregate3() with two calls bundled:
    [0] token.permit(owner, sponsor, amount, deadline, v, r, s)
    [1] token.transferFrom(owner, recipient, amount)

  Both execute atomically in a single transaction. The compromised wallet
  never appears on-chain. The malicious receive() hook is never relevant.

SETUP:
  pip install web3 eth-account python-dotenv
  cp .env.rescue .env   # fill in values
  python rescue_permit.py
"""

import os
import sys
import time
from dotenv import load_dotenv
from web3 import Web3
from eth_account import Account
from eth_abi import encode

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

PERMIT_DEADLINE_OFFSET = 600  # 10 minutes

# Multicall3 — deployed at same address on all major EVM chains including Base
MULTICALL3_ADDRESS = Web3.to_checksum_address("0xcA11bde05977b3631167028862bE2a173976CA11")

# Known attacker delegation contract
MALICIOUS_DELEGATION = Web3.to_checksum_address("0x4460D7Fc87b1c124DE8a237867062b5D294B5e3c")

# ── ABIs ─────────────────────────────────────────────────────────────────────

ERC20_ABI = [
    {"name": "name",     "type": "function", "stateMutability": "view",
     "inputs": [], "outputs": [{"type": "string"}]},
    {"name": "symbol",   "type": "function", "stateMutability": "view",
     "inputs": [], "outputs": [{"type": "string"}]},
    {"name": "decimals", "type": "function", "stateMutability": "view",
     "inputs": [], "outputs": [{"type": "uint8"}]},
    {"name": "balanceOf","type": "function", "stateMutability": "view",
     "inputs": [{"name": "owner", "type": "address"}], "outputs": [{"type": "uint256"}]},
    {"name": "nonces",   "type": "function", "stateMutability": "view",
     "inputs": [{"name": "owner", "type": "address"}], "outputs": [{"type": "uint256"}]},
    {"name": "DOMAIN_SEPARATOR", "type": "function", "stateMutability": "view",
     "inputs": [], "outputs": [{"type": "bytes32"}]},
    {"name": "permit",   "type": "function", "stateMutability": "nonpayable",
     "inputs": [
         {"name": "owner",    "type": "address"},
         {"name": "spender",  "type": "address"},
         {"name": "value",    "type": "uint256"},
         {"name": "deadline", "type": "uint256"},
         {"name": "v",        "type": "uint8"},
         {"name": "r",        "type": "bytes32"},
         {"name": "s",        "type": "bytes32"},
     ], "outputs": []},
    {"name": "transferFrom", "type": "function", "stateMutability": "nonpayable",
     "inputs": [
         {"name": "from",  "type": "address"},
         {"name": "to",    "type": "address"},
         {"name": "value", "type": "uint256"},
     ], "outputs": [{"type": "bool"}]},
]

MULTICALL3_ABI = [
    {
        "name": "aggregate3",
        "type": "function",
        "stateMutability": "payable",
        "inputs": [{
            "name": "calls",
            "type": "tuple[]",
            "components": [
                {"name": "target",       "type": "address"},
                {"name": "allowFailure", "type": "bool"},
                {"name": "callData",     "type": "bytes"},
            ],
        }],
        "outputs": [{
            "name": "returnData",
            "type": "tuple[]",
            "components": [
                {"name": "success",    "type": "bool"},
                {"name": "returnData", "type": "bytes"},
            ],
        }],
    }
]

PERMIT_TYPEHASH = Web3.keccak(
    text="Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
)

# ── Helpers ───────────────────────────────────────────────────────────────────

def gas_params(w3: Web3, priority_gwei: float = 5.0) -> dict:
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
            print(f"    x {e}")
        sys.exit(1)


def check_permit_support(token, owner_address: str) -> bool:
    try:
        token.functions.nonces(owner_address).call()
        token.functions.DOMAIN_SEPARATOR().call()
        return True
    except Exception:
        return False


# ── EIP-712 Permit Signing ────────────────────────────────────────────────────

def sign_permit(token, owner_key: str, owner_address: str, spender_address: str,
                value: int, deadline: int) -> tuple:
    """
    Produces an EIP-712 permit signature off-chain.
    No transaction, no gas. Just a signed message.
    """
    nonce            = token.functions.nonces(owner_address).call()
    domain_separator = token.functions.DOMAIN_SEPARATOR().call()

    struct_hash = Web3.keccak(
        encode(
            ["bytes32", "address", "address", "uint256", "uint256", "uint256"],
            [PERMIT_TYPEHASH, owner_address, spender_address, value, nonce, deadline],
        )
    )
    digest = Web3.keccak(b"\x19\x01" + domain_separator + struct_hash)
    sig = Account.from_key(owner_key).signHash(digest)
    return sig.v, sig.r.to_bytes(32, "big"), sig.s.to_bytes(32, "big")


# ── Pre-flight ────────────────────────────────────────────────────────────────

def preflight(w3: Web3, executor_address: str, sponsor_address: str) -> list:
    print("── Pre-flight checks ──────────────────────────────────")

    code = w3.eth.get_code(Web3.to_checksum_address(executor_address))
    if code[:3] == bytes.fromhex("ef0100"):
        delegate = "0x" + code[3:].hex()
        print(f"  ! EIP-7702 delegation ACTIVE -> {delegate}")
    else:
        print(f"  i No active delegation")

    permit_tokens    = []
    no_permit_tokens = []

    print(f"\n  Checking {len(TOKEN_ADDRESSES)} token(s)...")
    for addr in TOKEN_ADDRESSES:
        addr  = Web3.to_checksum_address(addr)
        token = w3.eth.contract(address=addr, abi=ERC20_ABI)
        try:
            symbol   = token.functions.symbol().call()
            decimals = token.functions.decimals().call()
            balance  = token.functions.balanceOf(executor_address).call()
        except Exception as e:
            print(f"  x {addr[:10]}...: cannot read ({e})")
            continue

        if balance == 0:
            print(f"  x {symbol}: zero balance — skipping")
            continue

        human = balance / (10 ** decimals)
        if check_permit_support(token, executor_address):
            print(f"  OK {symbol}: permit supported — {human:.6f}")
            permit_tokens.append((addr, token, symbol, balance, decimals))
        else:
            print(f"  x {symbol}: permit NOT supported — use rescue_force_eth.py")
            no_permit_tokens.append(symbol)

    if no_permit_tokens:
        print(f"\n  Needs rescue_force_eth.py: {', '.join(no_permit_tokens)}")

    if not permit_tokens:
        print("\n  No permit-eligible tokens. Nothing to do here.")
        sys.exit(0)

    sponsor_eth = w3.eth.get_balance(sponsor_address)
    needed      = Web3.to_wei("0.002", "ether")
    print(f"\n  Sponsor ETH: {Web3.from_wei(sponsor_eth, 'ether')} ETH (need ~0.002)")
    if sponsor_eth < needed:
        shortfall = Web3.from_wei(needed - sponsor_eth, "ether")
        print(f"\n  x SPONSOR NEEDS FUNDING")
        print(f"    Address  : {sponsor_address}")
        print(f"    Send at least 0.002 ETH (shortfall: {shortfall} ETH)")
        sys.exit(1)

    print(f"\n  Pre-flight passed. {len(permit_tokens)} token(s) ready.")
    return permit_tokens


# ── Simulate ──────────────────────────────────────────────────────────────────

def simulate_multicall(w3: Web3, multicall, executor_address: str,
                        sponsor_address: str, tokens: list, recipient: str) -> list:
    print("\n── Simulating permit bundles (eth_call) ───────────────")
    deadline = int(time.time()) + PERMIT_DEADLINE_OFFSET
    safe     = []

    for addr, token, symbol, balance, decimals in tokens:
        try:
            v, r, s = sign_permit(
                token, EXECUTOR_KEY, executor_address,
                sponsor_address, balance, deadline
            )

            permit_data   = token.encodeABI(fn_name="permit",
                args=[executor_address, sponsor_address, balance, deadline, v, r, s])
            transfer_data = token.encodeABI(fn_name="transferFrom",
                args=[executor_address, Web3.to_checksum_address(recipient), balance])

            calls   = [(addr, False, permit_data), (addr, False, transfer_data)]
            results = multicall.functions.aggregate3(calls).call(
                {"from": sponsor_address},
                state_override={
                    sponsor_address: {"balance": hex(Web3.to_wei("0.01", "ether"))}
                }
            )

            human = balance / (10 ** decimals)
            if all(r[0] for r in results):
                print(f"  OK {symbol}: simulation passed ({human:.6f})")
                safe.append((addr, token, symbol, balance, decimals))
            else:
                for i, (success, _) in enumerate(results):
                    if not success:
                        fn = "permit" if i == 0 else "transferFrom"
                        print(f"  x {symbol}: {fn}() failed in simulation — skipping")
        except Exception as e:
            print(f"  x {symbol}: simulation error — {e}")

    return safe


# ── Rescue ────────────────────────────────────────────────────────────────────

def rescue_tokens_multicall(w3: Web3, multicall, sponsor: Account,
                             executor_address: str, tokens: list,
                             recipient: str) -> int:
    """
    One Multicall3 tx per token: permit() + transferFrom() atomically.
    No front-run window between the two calls.
    """
    recipient = Web3.to_checksum_address(recipient)
    gp        = gas_params(w3, priority_gwei=5.0)
    chain_id  = w3.eth.chain_id
    nonce     = w3.eth.get_transaction_count(sponsor.address, "pending")
    deadline  = int(time.time()) + PERMIT_DEADLINE_OFFSET
    rescued   = 0

    for addr, token, symbol, balance, decimals in tokens:
        human = balance / (10 ** decimals)
        print(f"\n  Token: {symbol} ({addr})")

        try:
            v, r, s = sign_permit(
                token, EXECUTOR_KEY, executor_address,
                sponsor.address, balance, deadline
            )

            permit_data   = token.encodeABI(fn_name="permit",
                args=[executor_address, sponsor.address, balance, deadline, v, r, s])
            transfer_data = token.encodeABI(fn_name="transferFrom",
                args=[executor_address, recipient, balance])

            calls = [(addr, False, permit_data), (addr, False, transfer_data)]

            tx = multicall.functions.aggregate3(calls).build_transaction({
                "from":    sponsor.address,
                "nonce":   nonce,
                "chainId": chain_id,
                **gp,
            })

            signed  = sponsor.sign_transaction(tx)
            tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
            print(f"  Sent: https://basescan.org/tx/{tx_hash.hex()}")

            receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
            if receipt["status"] == 1:
                print(f"  OK {human:.6f} {symbol} -> {recipient}")
                rescued += 1
            else:
                print(f"  x {symbol}: reverted on-chain")

            nonce += 1

        except Exception as e:
            print(f"  x {symbol}: {e}")
            nonce += 1

    return rescued


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    print("=" * 56)
    print("  PERMIT RESCUE — EIP-2612 Zero-ETH Token Recovery")
    print("=" * 56)

    validate_config()

    w3 = Web3(Web3.HTTPProvider(RPC_URL))
    if not w3.is_connected():
        print("ERROR: Cannot connect to RPC")
        sys.exit(1)

    executor  = Account.from_key(EXECUTOR_KEY)
    sponsor   = Account.from_key(SPONSOR_KEY)
    multicall = w3.eth.contract(address=MULTICALL3_ADDRESS, abi=MULTICALL3_ABI)

    print(f"\nCompromised wallet : {executor.address}")
    print(f"Sponsor wallet     : {sponsor.address}")
    print(f"Recipient          : {RECIPIENT}\n")

    tokens = preflight(w3, executor.address, sponsor.address)
    tokens = simulate_multicall(w3, multicall, executor.address, sponsor.address, tokens, RECIPIENT)

    if not tokens:
        print("\nAll simulations failed — nothing to rescue safely.")
        sys.exit(1)

    print(f"\n── Rescuing {len(tokens)} token(s) via Multicall3 ──────────────")
    rescued = rescue_tokens_multicall(w3, multicall, sponsor, executor.address, tokens, RECIPIENT)

    print("\n" + "=" * 56)
    print(f"  Result: {rescued}/{len(tokens)} tokens rescued")
    print("=" * 56)


if __name__ == "__main__":
    main()