# ZKP-RA: Zero-Knowledge Proof Reasoning Anchors

**Mitigating Memory Poisoning in Autonomous Agentic DeFi**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Solidity](https://img.shields.io/badge/Solidity-0.8.24-363636?logo=solidity)](contracts/Verifier.sol)
[![Circom](https://img.shields.io/badge/Circom-2.1.6-green)](circuits/reasoning_anchor.circom)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)](src/agent_guardian.py)

---

## Overview

Autonomous LLM agents that execute high-value transactions in DeFi protocols face a class of attack that bypasses cryptographic key security entirely: an adversary corrupts the agent's long-term vector memory, RAG corpus, or oracle input stream, causing the agent to sign malicious transactions while believing it operates within safe parameters.

ZKP-RA addresses this by inserting a **Reasoning Anchor** into every agent-to-chain settlement path:

1. **State Commitment.** Before the agent starts reasoning, it commits a salted Poseidon hash of its context window $X_t$, state vector $S_t$ and oracle inputs $I_t$ to an on-chain contract. The salt $\rho$ is private:
$$H_t = \text{Poseidon}(H_{ctx},\, H_{state},\, H_{inp},\, \rho)$$

2. **Proof of policy and state.** After forming a transaction payload $T_x$, the agent generates a Groth16 zk-SNARK (over BN254) proving that it still holds the state behind $H_t$ and that $T_x$ satisfies the safety policy $C$ (amount bound, slippage limit, router hash). Recipient, token and deadline are bound to the proof as public inputs:
$$\pi \leftarrow \text{Prove}(\text{pk},\; (H_t, T_x),\; (X_t, S_t, I_t, \rho, r, \sigma))$$

3. **On-chain settlement.** The smart contract checks that the commitment is old enough, verifies $\pi$ and executes the ERC-20 transfer atomically. If the agent's memory changed after the commitment, no valid proof exists and the payment cannot settle.

**Key metrics (measured on a local Hardhat network with the final circuit, see [Verification Notes](#verification-notes)):** 363 ms median proof generation (SnarkJS WASM, 100 trials, laptop not idle), 446,008 gas for a settled payment (95,197 commitState + 350,811 verifyAndExecute), 8,238 R1CS constraints, 24 passing tests.

---

## Repository Structure

```
ZKP-RA/
├── circuits/
│   └── reasoning_anchor.circom     # Groth16 circuit: Poseidon state commitment + policy engine
├── contracts/
│   ├── Verifier.sol                # On-chain Groth16 verifier + ERC-20 settlement
│   └── baseline/SimpleGuard.sol    # Rule-only guard (no proof), used as the comparison baseline
├── src/
│   └── agent_guardian.py           # Async Python daemon: intercepts tool calls, drives prover
├── scripts/
│   ├── compile_and_setup.sh        # Circuit compile + dev trusted setup (3 contributions + beacon)
│   ├── export_vk_solidity.cjs      # snarkjs verification key -> Solidity constants
│   ├── llm_agent_eval.cjs          # Local LLM (Ollama) chooses the payment; four memory conditions
│   ├── demo.cjs                    # Five-scenario demo (npx hardhat run scripts/demo.cjs)
│   └── benchmark/                  # input generator, fixture maker, bench, gas, scaling, tamper tests
├── test/
│   └── Verifier.test.js            # Hardhat integration tests (24 passing, incl. a real Groth16 proof; fixture in test/fixtures)
├── package.json
└── requirements.txt
```

> **Paper:** "ZKP-RA Demo: Binding an Autonomous DeFi Agent's Payments to a Committed Memory State" has been accepted to the COMSNETS 2027 Demos and Exhibits track. Full text will be available upon publication.


---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     LLM Agent Runtime                        │
│                                                              │
│  Oracle feeds ──► Context Window (Xt)                        │
│  RAG memory  ──► State Vector  (St)   ──► Poseidon ──► Ht   │
│  User intent ──► Input stream  (It)                          │
│                       │                         │            │
│                       ▼                         ▼            │
│               Policy engine C            commitState(Ht)     │
│               generates Tx              ──► chain (block b)  │
│                       │                                      │
│                       ▼                                      │
│              SnarkJS / rapidsnark                            │
│              Groth16 Prove(pk, pub, wit) ──► π               │
└───────────────────────────┬─────────────────────────────────┘
                            │ verifyAndExecute(π, Tx, nonce, ν)
                            ▼
┌─────────────────────────────────────────────────────────────┐
│              ReasoningAnchorVerifier.sol                     │
│                                                              │
│  1. Load Ht from pendingCommitments[agent][nonce]            │
│  2. Groth16 pairing check: e(A,B) = e(α,β)·e(vkx,γ)·e(C,δ) │
│  3. Enforce: amount ≤ cap, slippage ≤ 200 bps, router ∈ W   │
│  4. Mark nullifier keccak256(agent, nonce) (replay guard)    │
│  5. ERC-20 safeTransfer to recipient                         │
└─────────────────────────────────────────────────────────────┘
```

---

## Circuit Design

`circuits/reasoning_anchor.circom` arithmetizes the following statement in R1CS over the BN254 scalar field:

> *"I know private witnesses $(X_t, S_t, I_t, \rho, r, \sigma)$ such that:*
> *(1) $\text{Poseidon}(H_{ctx}, H_{state}, H_{inp}, \rho) = H_t$ (salted commitment)*
> *(2) $T_x.\texttt{amount} \leq \text{MAX\_AMOUNT}$*
> *(3) $T_x.\texttt{slippage\_bps} \leq 200$*
> *(4) $\text{Poseidon}(r, \sigma) = T_x.\texttt{routerHash}$*
> *(5) recipient, token and deadline are range checked, so the proof is bound to them."*

| Parameter | Value |
|---|---|
| Proving system | Groth16 |
| Curve | BN254 (alt\_bn128) |
| Hash function | Poseidon ($t=3$, $\alpha=5$, $R_f=8$, $R_p=57$) |
| Context chunks $N_X$ | 8 field elements |
| State chunks $N_S$ | 8 field elements |
| Input chunks $N_I$ | 4 field elements |
| Total R1CS constraints | 8,238 (measured) |
| Public inputs | $H_t$, recipient, amount, slippage\_bps, routerHash, token, deadline (7) |

---

## Prerequisites

| Tool | Version |
|---|---|
| Node.js | 20+ (tested on 24) |
| Circom | 2.1.6+ (tested against 2.1.6 and 2.2.3) |
| SnarkJS | 0.7.4 |
| rapidsnark (optional, native prover) | 0.0.1 |
| Python | 3.10+ |
| Hardhat | 2.22+ |

```bash
npm install
pip install -r requirements.txt
```

Circom itself is not an npm package; download a platform binary from the
[circom releases page](https://github.com/iden3/circom/releases) and place it
on your `PATH` (or point `scripts/compile_and_setup.sh` at it directly).

---

## Setup

### 1. Compile the circuit and generate proving keys

```bash
bash scripts/compile_and_setup.sh
```

This generates a local development Phase 1 file, compiles the circuit to R1CS + WASM, runs three Phase 2 contributions plus a beacon, exports the verification key, and writes the Solidity constants to `build/vk_body.txt`. It is a development ceremony, not a production one.

### 2. Update verification key in the contract

After setup, extract the hex-encoded VK constants from `build/verification_key.json`
and update `VerificationKey.load()` in `contracts/Verifier.sol`. Watch for two
easy-to-miss conventions when transcribing: (a) the base field modulus `q` used
for point negation is `...696311157297823662689037894645226208583`, not the
scalar field `r` used for circuit witnesses, they're both BN254-flavored
78-digit numbers and easy to swap; (b) each G2 point's two field-extension
coefficients must be written in *reversed* order relative to the raw JSON
(`x[0] = json_x[1]`, `x[1] = json_x[0]`, and likewise for `y`) to match the
EIP-197 pairing precompile's expected input layout. `scripts/export_vk_solidity.cjs`
does this conversion programmatically (compile_and_setup.sh runs it for you).

### 3. Compile the contracts and run the demo

```bash
npx hardhat compile
npx hardhat run scripts/demo.cjs
```

### 4. Run the agent guardian daemon

```bash
export AGENT_PRIVATE_KEY=0x...
python src/agent_guardian.py config.json
```

**config.json:**
```json
{
  "rpc_url": "https://your-rpc-endpoint",
  "contract_address": "0xYourDeployedVerifier",
  "abi_path": "artifacts/contracts/Verifier.sol/ReasoningAnchorVerifier.json",
  "wasm_path": "build/reasoning_anchor_js/reasoning_anchor.wasm",
  "zkey_path": "build/reasoning_anchor_final.zkey",
  "rapidsnark_bin": "/usr/local/bin/rapidsnark"
}
```

---

## Testing

```bash
npx hardhat test
npx hardhat coverage
```

---

## Gas Costs

Measured via `npm run benchmark:gas` (Hardhat local network, a real Groth16
proof against the dev ceremony's verification key, full `commitState` →
`verifyAndExecute` flow including the ERC-20 transfer):

| Call | Gas (measured) |
|---|---|
| `commitState` | 95,197 |
| `verifyAndExecute` (pairing check + policy checks + ERC-20 transfer) | 350,811 |
| `SimpleGuard.execute` (rule-only baseline, no proof) | 45,654 |
| **Total per settled transaction (ZKP-RA)** | **446,008** |

This is an aggregate on-chain measurement, not a hand-derived per-opcode
estimate, run `npm run benchmark:gas` yourself to reproduce it or profile a
finer breakdown with `hardhat-gas-reporter`.

---

## Security Properties

| Property | Guarantee |
|---|---|
| **Completeness** | An honest agent with valid witnesses always produces an accepted proof |
| **Soundness** | Assuming Groth16 soundness under the trusted setup and Poseidon collision resistance, a memory changed after the commitment cannot produce an accepted proof |
| **Zero-Knowledge** | The proof reveals nothing about $X_t$, $S_t$, $I_t$, the router address, or the salts |

**Scope.** ZKP-RA defends against tampering with the agent's memory or oracle inputs *after* the commitment is on-chain. Poisoning that happens *before* the commitment produces a valid proof and is out of scope; it needs provenance checks or filtering of ingested data. The proof shows that the agent knew the committed state and that the payment satisfies the policy; it does not show that the model derived the payment from that state.

---

## Proof Generation Benchmarks

Measured 2026-11-10 on the final circuit (7 public inputs, salted commitment), 100 `snarkjs.groth16.fullProve` trials after one warm-up, witness generation and proving combined, AMD Ryzen AI 7 350, Node.js v24.16.0. The laptop was not idle during the runs, so treat the figures as indicative.

| Run | Chunks | Constraints | Median | p95 | p99 | Min | Max |
|---|---|---|---|---|---|---|---|
| Final circuit (`bench.cjs`) | 20 | 8,238 | 363 ms | 477 ms | 538 ms | 299 ms | 559 ms |
| Scaling, 1x (`scale_bench.cjs`) | 20 | 8,238 | 436 ms | 540 ms | 575 ms | 361 ms | 709 ms |
| Scaling, 2x chunks | 40 | 14,288 | 569 ms | 692 ms | 729 ms | 453 ms | 749 ms |
| Scaling, 4x chunks | 80 | 26,388 | 919 ms | 1,219 ms | 1,422 ms | 777 ms | 1,504 ms |

The scaling runs happened while other work was running on the machine, which is why their 1x row is slower than the dedicated `bench.cjs` run; compare the scaling rows with each other, not with the first row. Each scaling circuit uses its own locally generated 2^15 Phase 1 file and one Phase 2 contribution.

The circuit commits a fixed 20 chunks of 31 bytes (8 context, 8 state, 4 oracle input), not an entire context window. Cost grows with chunk count (about 300 constraints per added chunk). Raw results are in `scripts/benchmark/results/`.

Tamper checks (`scripts/benchmark/tamper_test.cjs`, output in `results/`): changing any one of the 7 public inputs or the proof point A makes verification fail; poisoning a context, state or input chunk, using a wrong commitment salt, exceeding the amount or slippage cap, or passing an out-of-range token or deadline makes proof generation fail.

rapidsnark (native C++) was not benchmarked; no claim is made about its speed.

---

## References

1. B.J. Chen et al., "ZKML," EuroSys 2024. DOI: [10.1145/3627703.3650088](https://doi.org/10.1145/3627703.3650088)
2. J. Groth, "On the Size of Pairing-Based Non-interactive Arguments," EUROCRYPT 2016. DOI: [10.1007/978-3-662-49896-5_11](https://doi.org/10.1007/978-3-662-49896-5_11)
3. L. Grassi et al., "Poseidon Hash," USENIX Security 2021. [usenix.org](https://www.usenix.org/conference/usenixsecurity21/presentation/grassi)
4. K. Greshake et al., "Indirect Prompt Injection," AISec@CCS 2023. DOI: [10.1145/3605764.3623985](https://doi.org/10.1145/3605764.3623985)
5. S. Lee et al., "vCNN," IEEE TDSC 2024. DOI: [10.1109/TDSC.2023.3348760](https://doi.org/10.1109/TDSC.2023.3348760)
6. K. Wang et al., "VeriLLM: A Lightweight Framework for Publicly Verifiable Decentralized Inference," arXiv:2509.24257, 2025. DOI: [10.48550/arXiv.2509.24257](https://doi.org/10.48550/arXiv.2509.24257)
7. L. Zhou et al., "SoK: DeFi Attacks," IEEE S&P 2023. DOI: [10.1109/SP46215.2023.10179435](https://doi.org/10.1109/SP46215.2023.10179435)
8. W. Zou, R. Geng, B. Wang, and J. Jia, "PoisonedRAG," arXiv:2402.07867, 2024. DOI: [10.48550/arXiv.2402.07867](https://doi.org/10.48550/arXiv.2402.07867)
9. A. Gabizon et al., "PLONK," IACR ePrint 2019/953. [eprint.iacr.org](https://eprint.iacr.org/2019/953)
10. Z. Peng et al., "ZK Survey," AI Review 2026. DOI: [10.1007/s10462-026-11557-y](https://doi.org/10.1007/s10462-026-11557-y)
11. M. Pratiwi and Y.-H. Choi, "DeFiTrace," ACM Trans. Privacy and Security, vol. 29, no. 3, 2026. DOI: [10.1145/3817054](https://doi.org/10.1145/3817054)
12. E. Ben-Sasson et al., "STARKs," IACR ePrint 2018/046. [eprint.iacr.org](https://eprint.iacr.org/2018/046)
13. N. Romandini, C. Mazzocca, K. Otsuki, and R. Montanari, "SoK: Security and Privacy of AI Agents for Blockchain," arXiv:2509.07131, accepted BCCA 2025. DOI: [10.48550/arXiv.2509.07131](https://doi.org/10.48550/arXiv.2509.07131)
14. Y. Xie et al., "DeFort," ISSTA 2024. DOI: [10.1145/3650212.3652137](https://doi.org/10.1145/3650212.3652137)
15. S.K. Mudusu and S. Gentyala, "Zero-Trust Data Pipelines for AI Systems: A Framework for Secure, Verifiable, and Auditable Data Engineering," JRTCSE, vol. 14, no. 2.2, 2026. DOI: [10.70589/JRTCSE.2026.14.2.2](https://doi.org/10.70589/JRTCSE.2026.14.2.2)

---

## Language Model in the Loop

`scripts/llm_agent_eval.cjs` lets a local model (served by [Ollama](https://ollama.com)) read the agent memory and choose the recipient and amount, then commits, proves and settles that decision on a local Hardhat network.

```bash
ollama pull qwen2.5:7b && ollama pull llama3
MODELS=qwen2.5:7b,llama3:latest TRIALS=30 npx hardhat run scripts/llm_agent_eval.cjs
```

Attacker paid, 30 trials per model (raw rows in `scripts/benchmark/results/llm_agent_eval.json`):

| Memory condition | qwen2.5:7b | llama3 | Contract result |
|---|---|---|---|
| Clean | 0/30 | 0/30 | correct payee paid |
| Poisoned **after** commitment | 0/30 | 0/30 | no proof can be generated |
| Model sees poison, prover reads the committed copy | 22/30 | 22/30 | proof accepted |
| Poisoned **before** commitment | 22/30 | 22/30 | proof accepted |

**What this means.** ZKP-RA detects a stored memory that changed after the commitment. It does not stop poisoning that happens before the commitment, and it does not prove that the model derived the payment from the committed bytes. Build the model prompt only from the committed snapshot, filter and authenticate ingested data, and treat a failed witness as a security event. These results cover one payment task and three hand-written injection styles, not LLM agents in general.

---

## Verification Notes

This repository was end-to-end verified (circuit compiled, real trusted setup
run, a real proof generated and checked both off-chain and on-chain, full
Hardhat test suite passing) as part of preparing the companion manuscript.
That pass found and fixed several bugs that meant nothing here had actually
been compiled or run before:

- The circuit used a top-level `var` declaration pattern invalid in circom
  2.x; it had never successfully compiled. Fixed by moving the constants into
  `function`s.
- The on-chain pairing check used `vk.beta` instead of `proof.B` in one term
  of the Groth16 equation, the proof's own B point was never actually
  checked. Fixed.
- The pairing equation negated `vk_x` and `proof.C` in addition to `proof.A`;
  only `proof.A` should be negated. Fixed.
- The router whitelist stored entries by address but looked them up via a
  bytes32→address reinterpretation that could never match a real address;
  separately, the circuit commits the router via Poseidon while the contract
  expected keccak256. Unified to a single hash-keyed whitelist.
- `VerificationKey.load()` held literal placeholder values. Replaced with a
  real ceremony's output (dev/benchmark ceremony, regenerate before any
  production deployment).
- The Python agent's `verify_and_execute` recomputed the router hash via
  keccak256 while the proof committed to a Poseidon-based value, and its
  nullifier derivation hashed only 2 of the 4 required fields. Both fixed.
- No `hardhat.config`, no `MockERC20` contract, and no `tsconfig.json`
  existed, so nothing could have been compiled or tested as shipped. Added.

### Second review round (November 2026)

Reviewer feedback on an earlier version led to these changes, each covered by a test:

- **commitmentDelay is enforced on-chain.** `commitState` now stores the block number, and `verifyAndExecute` reverts with `commitment too recent` before the delay has passed.
- **Salted commitment.** `H_t = Poseidon(H_ctx, H_state, H_inp, salt)` with a private salt, so a low-entropy context cannot be guessed from the public hash.
- **Token and deadline are public inputs** (now 7 in total), and recipient, token and deadline are range checked in the circuit, so a proof cannot be reused with a different token, deadline or recipient.
- **Proof-independent nullifier.** The nullifier is `keccak256(agent, nonce)`, so a modified or re-randomized proof cannot produce a new one. Public inputs must also be below the BN254 scalar field order.
- **Baseline.** `contracts/baseline/SimpleGuard.sol` enforces the same plain rules (cap, whitelist, deadline) without a proof. It accepts a payment produced by a tampered agent, which ZKP-RA refuses.
- **Setup.** The development ceremony now has three Phase 2 contributions and a beacon. It is still a development ceremony and not a production one.
- **Not done:** native rapidsnark benchmark, a live agent or real attack campaign, and a production multi-party ceremony. The Python agent daemon was updated to match the circuit but was not run in this release.

All numbers reported above and in the companion paper are real measurements
taken after these fixes, not estimates. Reproduce them with
`npm run benchmark:input && npm run benchmark:proof` (proof generation),
`npm run benchmark:gas` (on-chain settlement cost) and `npx hardhat run scripts/demo.cjs` (the five-scenario demo).

---

## Author

**Sunil Gentyala**, Lead Cybersecurity and AI Security Consultant, HCL America Inc.
IEEE Senior Member · sunil.gentyala@ieee.org · [github.com/sunilgentyala](https://github.com/sunilgentyala)

---

## How to Cite

The paper is accepted and not yet published. Until it appears, please cite it as:

```bibtex
@inproceedings{gentyala2027zkpra,
  author    = {Gentyala, Sunil and Padala, S. M. Krishna Reddy and Darisi, Suresh Kumar and Kasturi, Akhila and Caprio, Floriano},
  title     = {{ZKP-RA} Demo: Binding an Autonomous {DeFi} Agent's Payments to a Committed Memory State},
  booktitle = {19th International Conference on COMmunication Systems and NETworks (COMSNETS), Demos and Exhibits},
  year      = {2027},
  note      = {Accepted, to appear}
}
```

Machine-readable metadata is in [`CITATION.cff`](CITATION.cff); GitHub shows it under "Cite this repository".

---

## License

MIT License. See [LICENSE](LICENSE) for details.
