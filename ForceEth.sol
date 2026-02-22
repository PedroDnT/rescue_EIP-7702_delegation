// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * ForceEth.sol
 * ────────────
 * Deploys and immediately selfdestructs, force-pushing ETH to a target
 * address WITHOUT triggering any code on the recipient (no receive(), no fallback).
 *
 * Why selfdestruct bypasses receive():
 *   The EVM processes selfdestruct at the end of a transaction at the state
 *   level — it transfers the balance as a direct balance credit, not a CALL.
 *   No CALL means no receive() or fallback hook fires on the recipient.
 *   This is defined in the Yellow Paper and unchanged by EIP-6780, which only
 *   affects whether the contract itself is deleted (it still transfers ETH).
 *
 * Post-EIP-6780 note (Dencun, March 2024):
 *   selfdestruct only fully self-destructs the contract (removes code + storage)
 *   if the contract was CREATED in the same transaction. That's exactly what we do:
 *   deploy + selfdestruct in one constructor call. ETH transfer always works.
 *
 * Compiled bytecode (solc 0.8.20, optimized 200 runs):
 *   0x608060405260405160563803806056833981016040819052601e91602a565b
 *   806001600160a01b0316ff5b5f602082840312156039575f80fd5b81516001
 *   600160a01b0381168114604e575f80fd5b939250505056fe
 */
contract ForceEth {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}
