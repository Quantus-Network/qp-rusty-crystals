# Phase 0 spike

The gate for the SLH-DSA Lean proof. Phase 1 (the executable spec) and Phase 2 (the production refactor) are not started.

## What elaborated

Charon 0.1.341 (`f981ec142c425fd41aa6b1087112af0cb55c9409`), on `nightly-2026-11-25`, translated the spike in 0.26s. It warned that `cargo-miri` is not installed and fell back to rustc's default sysroot; the LLBC was still produced.

Aeneas `nightly-2026.12.12-b89ab1e` (Lean 4.36.0) translated that LLBC in 3.15s: 35 transparent functions, 43 opaque (core), 9 trait declarations, 30 trait impls. The generated Lean has no `sorry`. `lake build SlhSpike` against the prebuilt Aeneas library and its Mathlib cache (`fc4f59e577feb1a4956671bc04ac18aaaf8cd842`) completed, 3615 jobs.

Functions that came out transparent include `keccakf1600_round`, `keccakf1600`, `shake256_32`, the address setters, `secret_from_adrs`, `f`, `h`, `chain`, `leaf`, `node`, `Scratch::new`, both `absorb16`s, `compress256`, and `sha256_one_block`.

`node` has type

```
(xmss : Bool) (adrs : Adrs) (index height : U32) (out : Array U8 16) : Result (Adrs × Array U8 16)
```

## The stored `&mut` shape extracts

`Hasher<'a>` holds `&'a mut Scratch`. Aeneas turns the field into an owned `Scratch`. `Hasher::absorb16` returns

```
Result (scratch.Hasher × (scratch.Hasher → scratch.Hasher))
```

and ends `ok ({ scratch := s }, fun self1 => self1)`. The back-translation is the identity, which is what a reborrow that is given back looks like. The free function `absorb16` returns `Result Scratch`.

A parameter named `scratch` made Lean parse `scratch.Scratch` as a field projection. The parameter is named `buffer`.

## What the node proof is

`NodeEquiv.lean` is a Lean model of the spike's control flow, in `Init` only. It does not import Mathlib or Aeneas, and it does not use `bv_decide`, `native_decide`, or `bv_tac`.

`node_eq_rec` says the iterative scan of the `2^height` leaves under `nodeIndex` equals the recursive node, for both XMSS and FORS. The scan stores a left sibling when bit `j` of the leaf count is set, at

```
origin + done - (done % 2^(j+1))
```

shifted down by `j`. That is the left half of the aligned block, not `done - 2^j`.

The address story is part of the same induction. `Stable` keeps layer and tree, and for FORS also kind and keypair. An XMSS merge sets kind to `TREE` and clears keypair before `H`. `exec_inv` carries `Stable` through every leaf. `h` does not modify the address, and the sibling is the left child.

```
#print axioms SlhNode.node_eq_rec
#print axioms SlhNode.exec_inv
#print axioms SlhNode.step_ok
```

each prints `[propext, Classical.choice, Quot.sound]`.

This is not a proof that the extracted monadic `SlhSpike.node` equals `recNode`. The Rust tests check the same correspondence for heights 0 through 4, both trees, at node index 2, and check that layer and tree survive. `sha256_one_block(b"abc")` and `shake256_32(b"abc")` match the known digests. The transcription gap between the Rust and this model is the same kind of gap the rest of the project has to close.

## Height and shifts

The model stack is an unbounded function. The spike's stack is `[ [u8; 16]; 14 ]`. They agree whenever `height ≤ 14`: the loop stops once `level = height`, so the `level < MAX_HEIGHT` conjunct never rejects a store the math model performs. `u32` shifts match `Nat` shifts for shift amounts below 32, which holds for those heights. Nothing here assumes a 64-bit `usize`.

## Rebuild

The spike is its own Cargo workspace, so Charon's nightly wins over the repo's 1.93.0.

```
cd proof/spike
charon cargo --preset=aeneas -- --offline
aeneas -backend lean -split-files -abort-on-error -namespace SlhSpike -dest extracted slh_spike.llbc
```

Copy `extracted/Types.lean` and `extracted/Funs.lean` to `lean/SlhSpike/`. Point `lean/aeneas` at the Aeneas Lean backend (that symlink is not committed), then `lake build` from `proof/spike/lean`. `lean lean/NodeEquiv.lean` checks the proof on its own.
