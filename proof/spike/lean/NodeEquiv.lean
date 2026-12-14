/-
Phase 0: the iterative Merkle scan equals the recursive node, for an arbitrary
leaf and an arbitrary parent hash.

After `done` leaves, `left j` (j < height) holds the left half of the aligned
block of `2^(j+1)` leaves that contains those leaves, when bit `j` of `done`
is set. That is not "the node ending `2^j` leaves ago": after three leaves,
bit 1 is set and `left 1` is still the node on `[0, 2)`.

`layer` and `tree` are never written. An XMSS merge clears `keypair` through
`set_type_and_clear`; a FORS merge leaves `kind` and `keypair` as the caller
set them. The parent hash sees the sibling on the left.
-/

set_option autoImplicit false

namespace SlhNode

inductive Mode where
  | xmss
  | fors
  deriving DecidableEq

def WOTS_HASH : Nat := 0
def TREE : Nat := 2

structure Adrs where
  layer : Nat
  tree : Nat
  kind : Nat
  keypair : Nat
  height : Nat
  index : Nat
  deriving DecidableEq

def setTypeAndClear (a : Adrs) (kind : Nat) : Adrs :=
  { a with kind, keypair := 0, height := 0, index := 0 }

def setKeypair (a : Adrs) (keypair : Nat) : Adrs :=
  { a with keypair }

def setTreeHeight (a : Adrs) (height : Nat) : Adrs :=
  { a with height }

def setTreeIndex (a : Adrs) (index : Nat) : Adrs :=
  { a with index }

def setHash (a : Adrs) (hash : Nat) : Adrs :=
  { a with index := hash }

def leafState (mode : Mode) (a : Adrs) (leafIndex : Nat) : Adrs :=
  match mode with
  | .xmss =>
      let a := setTypeAndClear a WOTS_HASH
      let a := setKeypair a leafIndex
      setHash a 14
  | .fors =>
      let a := setTreeHeight a 0
      setTreeIndex a leafIndex

def mergeState (mode : Mode) (a : Adrs) (level leafIndex : Nat) : Adrs :=
  let a :=
    match mode with
    | .xmss => setTypeAndClear a TREE
    | .fors => a
  let a := setTreeHeight a (level + 1)
  setTreeIndex a (leafIndex >>> (level + 1))

def afterLeaf (mode : Mode) (a : Adrs) (leafIndex : Nat) : Adrs :=
  match mode with
  | .xmss => { a with kind := WOTS_HASH, keypair := leafIndex, height := 0, index := 14 }
  | .fors => { a with height := 0, index := leafIndex }

def afterMerge (mode : Mode) (a : Adrs) (height index : Nat) : Adrs :=
  match mode with
  | .xmss => { a with kind := TREE, keypair := 0, height, index }
  | .fors => { a with height, index }

theorem leafState_base (mode : Mode) (a : Adrs) (leafIndex : Nat) :
    leafState mode a leafIndex = afterLeaf mode a leafIndex := by
  cases mode <;> rfl

def Stable (mode : Mode) (base a : Adrs) : Prop :=
  a.layer = base.layer ∧ a.tree = base.tree ∧
    (mode = .fors → a.kind = base.kind ∧ a.keypair = base.keypair)

theorem stable_base (mode : Mode) (base : Adrs) : Stable mode base base := by
  simp [Stable]

theorem leaf_on_stable (mode : Mode) (base a : Adrs) (leafIndex : Nat)
    (h : Stable mode base a) :
    leafState mode a leafIndex = afterLeaf mode base leafIndex ∧
      Stable mode base (leafState mode a leafIndex) := by
  cases mode with
  | xmss =>
      rcases h with ⟨hl, ht, _⟩
      simp [leafState, afterLeaf, setTypeAndClear, setKeypair, setHash, Stable, hl, ht]
  | fors =>
      rcases h with ⟨hl, ht, hid⟩
      rcases hid rfl with ⟨hk, hp⟩
      simp [leafState, afterLeaf, setTreeHeight, setTreeIndex, Stable, hl, ht, hk, hp]

theorem merge_agrees (mode : Mode) (base a : Adrs) (level leafIndex : Nat)
    (h : Stable mode base a) :
    mergeState mode a level leafIndex =
      afterMerge mode base (level + 1) (leafIndex >>> (level + 1)) ∧
      Stable mode base (mergeState mode a level leafIndex) := by
  cases mode with
  | xmss =>
      rcases h with ⟨hl, ht, _⟩
      simp [mergeState, afterMerge, setTypeAndClear, setTreeHeight, setTreeIndex, Stable, hl, ht]
  | fors =>
      rcases h with ⟨hl, ht, hid⟩
      rcases hid rfl with ⟨hk, hp⟩
      simp [mergeState, afterMerge, setTreeHeight, setTreeIndex, Stable, hl, ht, hk, hp]

theorem layer_tree_leaf (mode : Mode) (a : Adrs) (leafIndex : Nat) :
    (afterLeaf mode a leafIndex).layer = a.layer ∧
      (afterLeaf mode a leafIndex).tree = a.tree := by
  cases mode <;> simp [afterLeaf]

theorem layer_tree_merge (mode : Mode) (a : Adrs) (height index : Nat) :
    (afterMerge mode a height index).layer = a.layer ∧
      (afterMerge mode a height index).tree = a.tree := by
  cases mode <;> simp [afterMerge]

theorem xmss_merge_clears (a : Adrs) (height index : Nat) :
    let m := afterMerge .xmss a height index
    m.kind = TREE ∧ m.keypair = 0 ∧ m.height = height ∧ m.index = index := by
  simp [afterMerge, TREE]

theorem fors_merge_keeps_identity (a : Adrs) (height index : Nat) :
    let m := afterMerge .fors a height index
    m.kind = a.kind ∧ m.keypair = a.keypair ∧ m.height = height ∧ m.index = index := by
  simp [afterMerge]

def recNode {α : Type} (mode : Mode) (base : Adrs) (leafFn : Adrs → α)
    (hashFn : Adrs → α → α → α) : Nat → Nat → α
  | index, 0 => leafFn (afterLeaf mode base index)
  | index, n + 1 =>
      hashFn (afterMerge mode base (n + 1) index)
        (recNode mode base leafFn hashFn (index <<< 1) n)
        (recNode mode base leafFn hashFn ((index <<< 1) + 1) n)

structure Ctx (α : Type) where
  mode : Mode
  base : Adrs
  height : Nat
  origin : Nat
  leafFn : Adrs → α
  hashFn : Adrs → α → α → α

def climbFrom {α : Type} (c : Ctx α) (leafIndex : Nat) (left : Nat → α) (level : Nat) :
    Nat → α → α
  | 0, out => out
  | k + 1, out =>
      c.hashFn
        (afterMerge c.mode c.base (level + k + 1) (leafIndex >>> (level + k + 1)))
        (left (level + k))
        (climbFrom c leafIndex left level k out)

def foldFuel {α : Type} (c : Ctx α) (offset leafIndex : Nat) (left : Nat → α) :
    Nat → Nat → Adrs → α → Nat × Adrs × α
  | 0, level, addr, out => (level, addr, out)
  | fuel + 1, level, addr, out =>
      if level < c.height ∧ offset.testBit level = true then
        let addr := mergeState c.mode addr level leafIndex
        foldFuel c offset leafIndex left fuel (level + 1) addr
          (c.hashFn addr (left level) out)
      else
        (level, addr, out)

def setAt {α : Type} (f : Nat → α) (i : Nat) (v : α) : Nat → α :=
  fun j => if j = i then v else f j

theorem setAt_self {α : Type} (f : Nat → α) (i : Nat) (v : α) : setAt f i v i = v := by
  simp [setAt]

theorem setAt_ne {α : Type} (f : Nat → α) (i j : Nat) (v : α) (h : j ≠ i) :
    setAt f i v j = f j := by
  simp [setAt, h]

theorem climbFrom_step {α : Type} (c : Ctx α) (leafIndex : Nat) (left : Nat → α)
    (level k : Nat) (out : α) :
    climbFrom c leafIndex left level (k + 1) out =
      climbFrom c leafIndex left (level + 1) k
        (c.hashFn (afterMerge c.mode c.base (level + 1) (leafIndex >>> (level + 1)))
          (left level) out) := by
  induction k generalizing level with
  | zero => rfl
  | succ k ih =>
      unfold climbFrom
      rw [ih]
      unfold climbFrom
      have h1 : level + (k + 1) + 1 = (level + 1) + k + 1 := by omega
      have h2 : level + (k + 1) = (level + 1) + k := by omega
      have h3 : level + k + 1 = level + (1 + k) := by omega
      have h4 : k + (level + 1) = level + (1 + k) := by omega
      have h5 : level + 1 + k + 1 = level + (k + 1) + 1 := by omega
      simp only [h1, h2, h3, h4, h5]

theorem fold_climb {α : Type} (c : Ctx α) (offset leafIndex : Nat) (left : Nat → α)
    (level k fuel : Nat) (addr : Adrs) (out : α)
    (hfuel : fuel = c.height - level) (hle : level ≤ c.height) (hk : level + k ≤ c.height)
    (hbits : ∀ j, j < k → offset.testBit (level + j) = true)
    (hstop : level + k = c.height ∨ offset.testBit (level + k) = false)
    (hstab : Stable c.mode c.base addr) :
    ∃ addr', foldFuel c offset leafIndex left fuel level addr out =
        (level + k, addr', climbFrom c leafIndex left level k out) ∧
      Stable c.mode c.base addr' := by
  induction k generalizing level fuel addr out with
  | zero =>
      refine ⟨addr, ?_, hstab⟩
      cases fuel with
      | zero => simp [foldFuel, climbFrom]
      | succ fuel =>
          have hnot : ¬ (level < c.height ∧ offset.testBit level = true) := by
            intro h
            rcases hstop with hEq | hbit
            · omega
            · have hbit' : offset.testBit level = false := by simpa using hbit
              rw [hbit'] at h
              exact Bool.false_ne_true h.2
          simp [foldFuel, climbFrom, hnot]
  | succ k ih =>
      have hlt : level < c.height := by omega
      have hbit0 : offset.testBit level = true := hbits 0 (by omega)
      cases fuel with
      | zero => omega
      | succ fuel =>
          simp only [foldFuel, hlt, hbit0, true_and]
          rcases merge_agrees c.mode c.base addr level leafIndex hstab with ⟨haddr, hstab'⟩
          rcases ih (level + 1) fuel (mergeState c.mode addr level leafIndex)
              (c.hashFn (mergeState c.mode addr level leafIndex) (left level) out)
              (by omega) (by omega) (by omega)
              (by
                intro j hj
                simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using
                  hbits (j + 1) (by omega))
              (by simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using hstop)
              hstab' with
            ⟨addr', hfold, hstab''⟩
          refine ⟨addr', ?_, hstab''⟩
          rw [hfold, haddr]
          have hlevel : level + 1 + k = level + (k + 1) := by omega
          have hclimb := climbFrom_step c leafIndex left level k out
          simp [hlevel, hclimb.symm]

/-! Trailing zeros and the blocks they describe. -/

theorem tz_div_lt (n : Nat) (h : n ≠ 0) (he : n % 2 = 0) : n / 2 < n := by
  refine Nat.div_lt_self ?_ ?_
  · omega
  · decide

def tz : Nat → Nat
  | 0 => 0
  | n + 1 => if (n + 1) % 2 = 0 then tz ((n + 1) / 2) + 1 else 0
termination_by n => n
decreasing_by
  apply tz_div_lt
  · omega
  · simpa using ‹(n + 1) % 2 = 0›

theorem tz_odd (n : Nat) (h : n % 2 = 1) : tz n = 0 := by
  cases n with
  | zero => simp at h
  | succ n => simp [tz, h]

theorem tz_even (n : Nat) (hn : n ≠ 0) (h : n % 2 = 0) : tz n = tz (n / 2) + 1 := by
  cases n with
  | zero => exact absurd rfl hn
  | succ n => simp [tz, h]

theorem tz_spec (n : Nat) (hn : n ≠ 0) :
    (∀ j, j < tz n → n.testBit j = false) ∧ n.testBit (tz n) = true := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
      cases n with
      | zero => exact absurd rfl hn
      | succ n =>
          by_cases he : (n + 1) % 2 = 0
          · have hne : n + 1 ≠ 0 := by omega
            rw [tz_even (n + 1) hne he]
            have hlt : (n + 1) / 2 < n + 1 := tz_div_lt (n + 1) hne he
            have hdiv_ne : (n + 1) / 2 ≠ 0 := by
              intro h0
              have : n + 1 < 2 :=
                (Nat.div_eq_zero_iff_lt (k := 2) (by decide)).1 h0
              omega
            have ih' := ih ((n + 1) / 2) hlt hdiv_ne
            refine ⟨?_, ?_⟩
            · intro j hj
              cases j with
              | zero => simp [Nat.testBit_eq_decide_div_mod_eq, he]
              | succ j =>
                  rw [Nat.testBit_add_one]
                  exact ih'.1 j (by omega)
            · rw [Nat.testBit_add_one]
              exact ih'.2
          · have h1 : (n + 1) % 2 = 1 := by
              have := Nat.mod_lt (n + 1) (show 0 < 2 by decide)
              omega
            simp [tz_odd (n + 1) h1, Nat.testBit_eq_decide_div_mod_eq, h1]

theorem tz_repr (n : Nat) (hn : n ≠ 0) :
    n = 2 ^ tz n * (n / 2 ^ tz n) ∧ (n / 2 ^ tz n) % 2 = 1 := by
  have spec := tz_spec n hn
  have hmod : n % 2 ^ tz n = 0 := by
    apply Nat.eq_of_testBit_eq
    intro i
    simp only [Nat.testBit_mod_two_pow]
    by_cases hi : i < tz n
    · simp [hi, spec.1 i hi]
    · simp [hi]
  have hd := Nat.div_add_mod n (2 ^ tz n)
  refine ⟨?_, ?_⟩
  · exact by simpa [hmod, Nat.add_zero, Nat.mul_comm] using hd.symm
  · have hbit := spec.2
    rw [Nat.testBit_eq_decide_div_mod_eq] at hbit
    exact of_decide_eq_true hbit

theorem tz_two_pow (n : Nat) : tz (2 ^ n) = n := by
  induction n with
  | zero =>
      show tz (2 ^ 0) = 0
      simp [tz, Nat.pow_zero]
  | succ n ih =>
      have hne : 2 ^ (n + 1) ≠ 0 := Nat.ne_of_gt (Nat.two_pow_pos _)
      have he : 2 ^ (n + 1) % 2 = 0 := by
        have : 2 ∣ 2 ^ (n + 1) := by
          rw [Nat.pow_succ]
          exact Nat.dvd_mul_left _ _
        exact Nat.mod_eq_zero_of_dvd this
      rw [tz_even _ hne he]
      have hdiv : 2 ^ (n + 1) / 2 = 2 ^ n := by
        rw [Nat.pow_succ, Nat.mul_div_cancel _ (by decide : 0 < 2)]
      simp [hdiv, ih]

theorem tz_le_of_le_pow (n height : Nat) (hn : n ≠ 0) (h : n ≤ 2 ^ height) :
    tz n ≤ height := by
  rcases Nat.lt_or_ge height (tz n) with hlt | hle
  · have spec := tz_spec n hn
    have hge : 2 ^ tz n ≤ n := Nat.ge_two_pow_of_testBit spec.2
    have : 2 ^ tz n ≤ 2 ^ height := Nat.le_trans hge h
    have : tz n ≤ height := (Nat.pow_le_pow_iff_right (a := 2) (by decide)).mp this
    omega
  · exact hle

theorem low_ones_mod (n k : Nat) (h : ∀ j, j < k → n.testBit j = true) :
    n % 2 ^ k = 2 ^ k - 1 := by
  apply Nat.eq_of_testBit_eq
  intro i
  simp only [Nat.testBit_mod_two_pow, Nat.testBit_two_pow_sub_one]
  by_cases hi : i < k
  · simp [hi, h i hi]
  · simp [hi]

theorem mod_ge (n k : Nat) (h : n % 2 ^ k = 2 ^ k - 1) : 2 ^ k - 1 ≤ n := by
  have : n % 2 ^ k ≤ n := Nat.mod_le n _
  omega

theorem pred_low_ones (n : Nat) (hn : n ≠ 0) :
    (∀ j, j < tz n → (n - 1).testBit j = true) ∧ (n - 1).testBit (tz n) = false := by
  rcases tz_repr n hn with ⟨heq, hodd⟩
  generalize hk : tz n = k at heq hodd
  generalize ho : n / 2 ^ k = odd at heq hodd
  have hodd' : odd % 2 = 1 := hodd
  have hpos : 0 < odd := by
    have : odd % 2 < 2 := Nat.mod_lt _ (by decide)
    omega
  have hpow : 0 < 2 ^ k := Nat.two_pow_pos _
  have hn' : n = 2 ^ k * odd := heq
  have hsplit : (odd - 1) + 1 = odd := Nat.sub_add_cancel (Nat.succ_le_of_lt hpos)
  have hn2 : n = 2 ^ k * (odd - 1) + 2 ^ k := by
    have : n = 2 ^ k * ((odd - 1) + 1) := by
      rw [hn']
      exact congrArg (fun x => 2 ^ k * x) hsplit.symm
    rw [this, Nat.mul_add, Nat.mul_one]
  have hsub : n - 1 = 2 ^ k * (odd - 1) + (2 ^ k - 1) := by
    have hb : 1 ≤ 2 ^ k := Nat.succ_le_of_lt hpow
    calc
      n - 1 = 2 ^ k * (odd - 1) + 2 ^ k - 1 := by rw [hn2]
      _ = 2 ^ k * (odd - 1) + (2 ^ k - 1) := Nat.add_sub_assoc hb _
  have hb : 2 ^ k - 1 < 2 ^ k := by omega
  refine ⟨?_, ?_⟩
  · intro j hj
    have hbit : (2 ^ k - 1).testBit j = true := by
      simp [Nat.testBit_two_pow_sub_one, hj]
    rw [hsub]
    have := Nat.testBit_two_pow_mul_add (odd - 1) hb j
    simpa [hbit, hj] using this
  · rw [hsub]
    have := Nat.testBit_two_pow_mul_add (odd - 1) hb k
    have hnot : ¬ k < k := Nat.lt_irrefl _
    simp only [this, hnot, ite_false, Nat.sub_self]
    have hmod0 : (odd - 1) % 2 = 0 := by
      have hd := Nat.div_add_mod odd 2
      have : odd = 2 * (odd / 2) + 1 := by simpa [hodd'] using hd.symm
      have : odd - 1 = 2 * (odd / 2) := by omega
      rw [this]
      exact Nat.mod_eq_zero_of_dvd (Nat.dvd_mul_right 2 _)
    simp [Nat.testBit_eq_decide_div_mod_eq, hmod0]

theorem testBit_above_tz (n j : Nat) (hn : n ≠ 0) (hj : tz n < j) :
    n.testBit j = (n - 1).testBit j := by
  rcases tz_repr n hn with ⟨heq, hodd⟩
  generalize hk : tz n = k at heq hodd
  generalize ho : n / 2 ^ k = odd at heq hodd
  have hodd' : odd % 2 = 1 := hodd
  have hpos : 0 < odd := by
    have : odd % 2 < 2 := Nat.mod_lt _ (by decide)
    omega
  have hn' : n = 2 ^ k * odd := heq
  have hsplit : (odd - 1) + 1 = odd := Nat.sub_add_cancel (Nat.succ_le_of_lt hpos)
  have hn2 : n = 2 ^ k * (odd - 1) + 2 ^ k := by
    have : n = 2 ^ k * ((odd - 1) + 1) := by
      rw [hn']
      exact congrArg (fun x => 2 ^ k * x) hsplit.symm
    rw [this, Nat.mul_add, Nat.mul_one]
  have hsub : n - 1 = 2 ^ k * (odd - 1) + (2 ^ k - 1) := by
    have hb : 1 ≤ 2 ^ k := Nat.succ_le_of_lt (Nat.two_pow_pos k)
    calc
      n - 1 = 2 ^ k * (odd - 1) + 2 ^ k - 1 := by rw [hn2]
      _ = 2 ^ k * (odd - 1) + (2 ^ k - 1) := Nat.add_sub_assoc hb _
  have hleft : n.testBit j = odd.testBit (j - k) := by
    have hkj : k ≤ j := by omega
    have hnmul : n = odd * 2 ^ k := by rw [hn', Nat.mul_comm]
    have hbit := Nat.testBit_mul_two_pow odd j k
    rw [← hnmul] at hbit
    simpa [hkj] using hbit
  have hright : (n - 1).testBit j = (odd - 1).testBit (j - k) := by
    have hb : 2 ^ k - 1 < 2 ^ k := by omega
    have hnot : ¬ j < k := by omega
    have := Nat.testBit_two_pow_mul_add (odd - 1) hb j
    simpa [hsub, hnot] using this
  have hshift : j - k = (j - k - 1) + 1 := by omega
  have hdiv : odd / 2 = (odd - 1) / 2 := by
    have hd := Nat.div_add_mod odd 2
    have : odd = 2 * (odd / 2) + 1 := by simpa [hodd'] using hd.symm
    omega
  rw [hleft, hright, hshift, Nat.testBit_add_one, Nat.testBit_add_one, hdiv]

theorem origin_add_testBit (origin height off j : Nat)
    (horigin : origin % 2 ^ height = 0) (hoff : off < 2 ^ height) (hj : j < height) :
    (origin + off).testBit j = off.testBit j := by
  have hd := Nat.div_add_mod origin (2 ^ height)
  have hdiv : origin = 2 ^ height * (origin / 2 ^ height) := by
    simpa [horigin, Nat.add_zero, Nat.mul_comm] using hd.symm
  rw [hdiv]
  have hbit := Nat.testBit_two_pow_mul_add (origin / 2 ^ height) hoff j
  simpa [hj] using hbit

theorem mul_add_mod (m a b : Nat) (hm : 0 < m) (hb : b < m) : (m * a + b) % m = b := by
  have hmod : (b + m * a) % m = b % m := Nat.add_mul_mod_self_left b m a
  have : (m * a + b) % m = b % m := by simpa [Nat.add_comm] using hmod
  simpa [Nat.mod_eq_of_lt hb] using this

theorem aligned_cancel (n k : Nat) (h : n % 2 ^ k = 2 ^ k - 1) :
    n - (2 ^ k - 1) = n / 2 ^ k * 2 ^ k := by
  have hge := mod_ge n k h
  have hd := Nat.div_add_mod n (2 ^ k)
  have : n = 2 ^ k * (n / 2 ^ k) + (2 ^ k - 1) := by simpa [h] using hd.symm
  have : n = n / 2 ^ k * 2 ^ k + (2 ^ k - 1) := by simpa [Nat.mul_comm] using this
  omega

theorem shiftLeft_mod (n k : Nat) : (n <<< k) % 2 ^ k = 0 := by
  rw [Nat.shiftLeft_eq]
  exact Nat.mod_eq_zero_of_dvd (Nat.dvd_mul_left (2 ^ k) n)

theorem shiftRight_shiftLeft (n k : Nat) : (n <<< k) >>> k = n := by
  simp [Nat.shiftLeft_eq, Nat.shiftRight_eq_div_pow]
  exact Nat.mul_div_cancel n (Nat.two_pow_pos k)

theorem index_child (leafIndex k : Nat)
    (hbits : ∀ j, j < k + 1 → leafIndex.testBit j = true) :
    let start := leafIndex - (2 ^ (k + 1) - 1)
    let idx := start >>> (k + 1)
    2 ^ (k + 1) - 1 ≤ leafIndex ∧
      leafIndex >>> (k + 1) = idx ∧
      (leafIndex - (2 ^ (k + 1) - 1)) >>> k = idx <<< 1 ∧
      (leafIndex - (2 ^ k - 1)) >>> k = (idx <<< 1) + 1 := by
  intro start idx
  have hmod := low_ones_mod leafIndex (k + 1) hbits
  have hge := mod_ge leafIndex (k + 1) hmod
  have hstart := aligned_cancel leafIndex (k + 1) hmod
  have hpow : 0 < 2 ^ (k + 1) := Nat.two_pow_pos _
  have hdiv : leafIndex >>> (k + 1) = leafIndex / 2 ^ (k + 1) := Nat.shiftRight_eq_div_pow _ _
  have hidx : idx = start / 2 ^ (k + 1) := by
    simp [idx, start, Nat.shiftRight_eq_div_pow]
  have hmul : start = (leafIndex / 2 ^ (k + 1)) * 2 ^ (k + 1) := by
    simpa [start] using hstart
  have hq : start / 2 ^ (k + 1) = leafIndex / 2 ^ (k + 1) := by
    rw [hmul]
    exact Nat.mul_div_cancel _ hpow
  refine ⟨hge, ?_, ?_, ?_⟩
  · simp [hdiv, hidx, hq]
  · have htwice : start / 2 ^ k = leafIndex / 2 ^ (k + 1) * 2 := by
      have hsplit : 2 ^ (k + 1) = 2 ^ k * 2 := by simp [Nat.pow_succ, Nat.mul_comm]
      have hpos : 0 < 2 ^ k := Nat.two_pow_pos k
      have : start = 2 ^ k * (leafIndex / 2 ^ (k + 1) * 2) := by
        calc
          start = (leafIndex / 2 ^ (k + 1)) * 2 ^ (k + 1) := hmul
          _ = (leafIndex / 2 ^ (k + 1)) * (2 ^ k * 2) := by rw [hsplit]
          _ = (leafIndex / 2 ^ (k + 1)) * (2 * 2 ^ k) := by rw [Nat.mul_comm (2 ^ k) 2]
          _ = ((leafIndex / 2 ^ (k + 1)) * 2) * 2 ^ k := by rw [← Nat.mul_assoc]
          _ = 2 ^ k * (leafIndex / 2 ^ (k + 1) * 2) := by rw [Nat.mul_comm]
      rw [this, Nat.mul_div_cancel_left _ hpos]
    simp [Nat.shiftRight_eq_div_pow, hidx, htwice, hq, Nat.shiftLeft_eq, start]
  · have hlow := low_ones_mod leafIndex k (fun j hj => hbits j (by omega))
    have hright := aligned_cancel leafIndex k hlow
    have hr : leafIndex - (2 ^ k - 1) = start + 2 ^ k := by
      have : 2 ^ (k + 1) - 1 = 2 ^ k + (2 ^ k - 1) := by
        have : 2 ^ (k + 1) = 2 ^ k * 2 := by simp [Nat.pow_succ]
        omega
      omega
    have hpos : 0 < 2 ^ k := Nat.two_pow_pos k
    have hpacked : start + 2 ^ k = 2 ^ k * (leafIndex / 2 ^ (k + 1) * 2 + 1) := by
      have hsplit : 2 ^ (k + 1) = 2 ^ k * 2 := by simp [Nat.pow_succ, Nat.mul_comm]
      have : start = 2 ^ k * (leafIndex / 2 ^ (k + 1) * 2) := by
        calc
          start = (leafIndex / 2 ^ (k + 1)) * 2 ^ (k + 1) := hmul
          _ = (leafIndex / 2 ^ (k + 1)) * (2 ^ k * 2) := by rw [hsplit]
          _ = (leafIndex / 2 ^ (k + 1)) * (2 * 2 ^ k) := by rw [Nat.mul_comm (2 ^ k) 2]
          _ = ((leafIndex / 2 ^ (k + 1)) * 2) * 2 ^ k := by rw [← Nat.mul_assoc]
          _ = 2 ^ k * (leafIndex / 2 ^ (k + 1) * 2) := by rw [Nat.mul_comm]
      rw [this]
      have :
          2 ^ k * (leafIndex / 2 ^ (k + 1) * 2) + 2 ^ k =
            2 ^ k * (leafIndex / 2 ^ (k + 1) * 2) + 2 ^ k * 1 := by
        rw [Nat.mul_one]
      rw [this, ← Nat.mul_add]
    have hdivr : (start + 2 ^ k) / 2 ^ k = start / 2 ^ k + 1 := by
      have htwice : start / 2 ^ k = leafIndex / 2 ^ (k + 1) * 2 := by
        have : start = 2 ^ k * (leafIndex / 2 ^ (k + 1) * 2) := by
          have : 2 ^ k * (leafIndex / 2 ^ (k + 1) * 2 + 1) =
              2 ^ k * (leafIndex / 2 ^ (k + 1) * 2) + 2 ^ k := by
            rw [Nat.mul_add, Nat.mul_one]
          have := hpacked
          omega
        rw [this, Nat.mul_div_cancel_left _ hpos]
      rw [hpacked, Nat.mul_div_cancel_left _ hpos, htwice]
    have htwice : start / 2 ^ k = leafIndex / 2 ^ (k + 1) * 2 := by
      have : (start + 2 ^ k) / 2 ^ k = leafIndex / 2 ^ (k + 1) * 2 + 1 := by
        rw [hpacked, Nat.mul_div_cancel_left _ hpos]
      omega
    simp [hr, Nat.shiftRight_eq_div_pow, hdivr, htwice, Nat.shiftLeft_eq, hidx, hq, start]


theorem climb_eq_rec {α : Type} (c : Ctx α) (k leafIndex : Nat) (left : Nat → α)
    (hbits : ∀ j, j < k → leafIndex.testBit j = true)
    (hleft : ∀ j, j < k →
      left j = recNode c.mode c.base c.leafFn c.hashFn
        ((leafIndex - (2 ^ (j + 1) - 1)) >>> j) j) :
    climbFrom c leafIndex left 0 k (c.leafFn (afterLeaf c.mode c.base leafIndex)) =
      recNode c.mode c.base c.leafFn c.hashFn
        ((leafIndex - (2 ^ k - 1)) >>> k) k := by
  induction k with
  | zero => simp [climbFrom, recNode, Nat.pow_zero, Nat.shiftRight_zero]
  | succ k ih =>
      have hchild := index_child leafIndex k hbits
      dsimp at hchild
      rcases hchild with ⟨_, hTop, hLeft, hRight⟩
      have hih :=
        ih (fun j hj => hbits j (Nat.lt_of_lt_of_le hj (Nat.le_succ k)))
          (fun j hj => hleft j (Nat.lt_of_lt_of_le hj (Nat.le_succ k)))
      have hslot := hleft k (Nat.lt_succ_self k)
      simp only [climbFrom, Nat.zero_add]
      rw [hih, hslot, hTop, hLeft, hRight]
      simp [recNode]

def step {α : Type} (c : Ctx α) (offset : Nat) (left : Nat → α) (addr : Adrs) :
    α × (Nat → α) × Adrs :=
  match
    foldFuel c offset (c.origin + offset) left c.height 0
      (leafState c.mode addr (c.origin + offset))
      (c.leafFn (leafState c.mode addr (c.origin + offset))) with
  | (level, addr, out) =>
      if level < c.height then
        (out, setAt left level out, addr)
      else
        (out, left, addr)

structure Scan (α : Type) where
  left : Nat → α
  last : α
  addr : Adrs

def StackInv {α : Type} (c : Ctx α) (done : Nat) (left : Nat → α) : Prop :=
  ∀ j, j < c.height → done.testBit j = true →
    left j = recNode c.mode c.base c.leafFn c.hashFn
      ((c.origin + done - (done % 2 ^ (j + 1))) >>> j) j

def LastInv {α : Type} (c : Ctx α) (done : Nat) (last : α) : Prop :=
  done = 0 ∨
    last = recNode c.mode c.base c.leafFn c.hashFn
      ((c.origin + done - 2 ^ tz done) >>> tz done) (tz done)

theorem sub_mod (n m : Nat) : n - n % m = m * (n / m) := by
  have hd := Nat.div_add_mod n m
  generalize hq : n / m = q at hd ⊢
  generalize hr : n % m = r at hd ⊢
  rw [hd.symm, Nat.add_sub_cancel]

theorem div_succ_of_not_last (n m : Nat) (hm : 0 < m) (h : n % m ≠ m - 1) :
    (n + 1) / m = n / m := by
  have hr : n % m < m := Nat.mod_lt n hm
  have hr1 : n % m + 1 < m := by omega
  have hd := Nat.div_add_mod n m
  have : n + 1 = m * (n / m) + (n % m + 1) := by
    have : n = m * (n / m) + n % m := by simpa [Nat.mul_comm] using hd.symm
    omega
  rw [this, Nat.mul_add_div hm, Nat.div_eq_of_lt hr1, Nat.add_zero]

theorem mod_after_tz (n : Nat) (hn : n ≠ 0) : n % 2 ^ (tz n + 1) = 2 ^ tz n := by
  rcases tz_repr n hn with ⟨heq, hodd⟩
  generalize hk : tz n = k at heq hodd
  have hsplit : n / 2 ^ k = 2 * ((n / 2 ^ k) / 2) + 1 := by
    have hd := Nat.div_add_mod (n / 2 ^ k) 2
    simpa [hodd] using hd.symm
  have hn' : n = 2 ^ (k + 1) * ((n / 2 ^ k) / 2) + 2 ^ k := by
    calc
      n = 2 ^ k * (n / 2 ^ k) := heq
      _ = 2 ^ k * (2 * ((n / 2 ^ k) / 2) + 1) := by
            exact congrArg (fun x => 2 ^ k * x) hsplit
      _ = 2 ^ k * (2 * ((n / 2 ^ k) / 2)) + 2 ^ k := by rw [Nat.mul_add, Nat.mul_one]
      _ = (2 ^ k * 2) * ((n / 2 ^ k) / 2) + 2 ^ k := by rw [Nat.mul_assoc]
      _ = 2 ^ (k + 1) * ((n / 2 ^ k) / 2) + 2 ^ k := by rw [← Nat.pow_succ]
  have hm : 0 < 2 ^ (k + 1) := Nat.two_pow_pos _
  have hb : 2 ^ k < 2 ^ (k + 1) := by
    have : 2 ^ k < 2 ^ k + 2 ^ k := Nat.lt_add_of_pos_right (Nat.two_pow_pos k)
    rwa [← Nat.mul_two, ← Nat.pow_succ] at this
  rw [hn']
  exact mul_add_mod (2 ^ (k + 1)) ((n / 2 ^ k) / 2) (2 ^ k) hm hb

theorem step_ok {α : Type} (c : Ctx α) (done : Nat) (left : Nat → α) (addr : Adrs)
    (hdone : done < 2 ^ c.height) (horigin : c.origin % 2 ^ c.height = 0)
    (hstack : StackInv c done left) (hstab : Stable c.mode c.base addr) :
    let r := step c done left addr
    StackInv c (done + 1) r.2.1 ∧ LastInv c (done + 1) r.1 ∧
      Stable c.mode c.base r.2.2 := by
  have hk : tz (done + 1) ≤ c.height :=
    tz_le_of_le_pow (done + 1) c.height (by omega) (by omega)
  have hpred := pred_low_ones (done + 1) (by omega)
  have hdone1 : (done + 1) - 1 = done := by omega
  have hbitsDone : ∀ j, j < tz (done + 1) → done.testBit j = true := by
    intro j hj
    simpa [hdone1] using hpred.1 j hj
  have hbitClear : done.testBit (tz (done + 1)) = false := by simpa [hdone1] using hpred.2
  have hstop : 0 + tz (done + 1) = c.height ∨
      done.testBit (0 + tz (done + 1)) = false := by
    rcases Nat.eq_or_lt_of_le hk with hEq | _
    · exact Or.inl (by simpa using hEq)
    · exact Or.inr (by simpa using hbitClear)
  rcases leaf_on_stable c.mode c.base addr (c.origin + done) hstab with ⟨hleaf, hstabL⟩
  have hfold :=
    fold_climb c done (c.origin + done) left 0 (tz (done + 1)) c.height
      (leafState c.mode addr (c.origin + done))
      (c.leafFn (leafState c.mode addr (c.origin + done))) rfl (by omega)
      (by simpa [Nat.zero_add] using hk)
      (by intro j hj; simpa using hbitsDone j hj) hstop hstabL
  rcases hfold with ⟨addr', hfoldEq, hstab'⟩
  have hleftStack : ∀ j, j < tz (done + 1) →
      left j = recNode c.mode c.base c.leafFn c.hashFn
        ((c.origin + done - (2 ^ (j + 1) - 1)) >>> j) j := by
    intro j hj
    have hmod := low_ones_mod done (j + 1) (fun i hi => hbitsDone i (by omega))
    have hstackj := hstack j (by omega) (hbitsDone j hj)
    simpa [hmod] using hstackj
  have hbitsLeaf : ∀ j, j < tz (done + 1) → (c.origin + done).testBit j = true := by
    intro j hj
    rw [origin_add_testBit c.origin c.height done j horigin hdone (by omega)]
    exact hbitsDone j hj
  have hclimb := climb_eq_rec c (tz (done + 1)) (c.origin + done) left hbitsLeaf hleftStack
  have hgePow : 2 ^ tz (done + 1) ≤ done + 1 := by
    rcases tz_repr (done + 1) (by omega) with ⟨heq, hodd⟩
    generalize hquot : (done + 1) / 2 ^ tz (done + 1) = odd at heq hodd
    have hpos : 0 < odd := by
      apply Nat.pos_of_ne_zero
      intro h0
      rw [h0] at hodd
      simp at hodd
    have : 2 ^ tz (done + 1) * 1 ≤ 2 ^ tz (done + 1) * odd :=
      Nat.mul_le_mul_left _ (Nat.succ_le_of_lt hpos)
    rw [Nat.mul_one, ← heq] at this
    exact this
  have hidx : c.origin + done - (2 ^ tz (done + 1) - 1) =
      c.origin + ((done + 1) - 2 ^ tz (done + 1)) := by
    have hle : 2 ^ tz (done + 1) - 1 ≤ done := by omega
    have hb : 0 < 2 ^ tz (done + 1) := Nat.two_pow_pos _
    have hsub : done - (2 ^ tz (done + 1) - 1) = (done + 1) - 2 ^ tz (done + 1) := by
      generalize hs : 2 ^ tz (done + 1) = s at hb hle hgePow
      cases s with
      | zero => exact absurd hb (by decide)
      | succ s =>
          rw [Nat.add_sub_cancel]
          exact (Nat.succ_sub_succ done s).symm
    rw [Nat.add_sub_assoc hle, hsub]
  have hout : c.leafFn (leafState c.mode addr (c.origin + done)) =
      c.leafFn (afterLeaf c.mode c.base (c.origin + done)) := by rw [hleaf]
  have hfold' :
      foldFuel c done (c.origin + done) left c.height 0
          (leafState c.mode addr (c.origin + done))
          (c.leafFn (leafState c.mode addr (c.origin + done))) =
        (tz (done + 1), addr',
          climbFrom c (c.origin + done) left 0 (tz (done + 1))
            (c.leafFn (afterLeaf c.mode c.base (c.origin + done)))) := by
    simpa [hout, Nat.zero_add] using hfoldEq
  by_cases hklt : tz (done + 1) < c.height
  · have hs : step c done left addr =
        (climbFrom c (c.origin + done) left 0 (tz (done + 1))
            (c.leafFn (afterLeaf c.mode c.base (c.origin + done))),
          setAt left (tz (done + 1))
            (climbFrom c (c.origin + done) left 0 (tz (done + 1))
              (c.leafFn (afterLeaf c.mode c.base (c.origin + done)))),
          addr') := by
      simp only [step]
      rw [hfold']
      simp [hklt]
    rw [hs]
    refine ⟨?_, ?_, hstab'⟩
    · intro j hj hbit
      by_cases hjk : j < tz (done + 1)
      · have hfalse := (tz_spec (done + 1) (by omega)).1 j hjk
        rw [hfalse] at hbit
        exact absurd hbit (Bool.false_ne_true)
      · have hgej : tz (done + 1) ≤ j := by omega
        rcases Nat.eq_or_lt_of_le hgej with hEq | hlt
        · have hmod := mod_after_tz (done + 1) (by omega)
          have hmod' : (done + 1) % 2 ^ (j + 1) = 2 ^ j := by simpa [hEq] using hmod
          have hclimb' :
              climbFrom c (c.origin + done) left 0 (tz (done + 1))
                  (c.leafFn (afterLeaf c.mode c.base (c.origin + done))) =
                recNode c.mode c.base c.leafFn c.hashFn
                  ((c.origin + ((done + 1) - 2 ^ tz (done + 1))) >>> tz (done + 1))
                  (tz (done + 1)) := by
            simpa [hidx] using hclimb
          dsimp
          rw [← hEq, setAt_self, hmod, Nat.add_sub_assoc hgePow]
          exact hclimb'
        · have hsame := testBit_above_tz (done + 1) j (by omega) hlt
          rw [hsame] at hbit
          have hold := hstack j hj hbit
          have hne : done % 2 ^ (j + 1) ≠ 2 ^ (j + 1) - 1 := by
            intro hEqm
            have hklt' : tz (done + 1) < j + 1 := by omega
            have hlow := Nat.testBit_mod_two_pow done (j + 1) (tz (done + 1))
            rw [hEqm, hbitClear] at hlow
            simp [Nat.testBit_two_pow_sub_one, hklt'] at hlow
          have hdiv := div_succ_of_not_last done (2 ^ (j + 1)) (Nat.two_pow_pos _) hne
          have hbase : done - done % 2 ^ (j + 1) =
              (done + 1) - (done + 1) % 2 ^ (j + 1) := by
            rw [sub_mod done, sub_mod (done + 1), hdiv]
          have hassoc : c.origin + (done + 1) - (done + 1) % 2 ^ (j + 1) =
              c.origin + (done - done % 2 ^ (j + 1)) := by
            rw [Nat.add_sub_assoc (Nat.mod_le _ _), ← hbase]
          have hleft : c.origin + done - done % 2 ^ (j + 1) =
              c.origin + (done - done % 2 ^ (j + 1)) :=
            Nat.add_sub_assoc (Nat.mod_le _ _) _
          simp [setAt_ne left (tz (done + 1)) j _ (by omega), hold, hassoc, hleft]
    · right
      have hassoc : c.origin + (done + 1) - 2 ^ tz (done + 1) =
          c.origin + ((done + 1) - 2 ^ tz (done + 1)) :=
        Nat.add_sub_assoc hgePow _
      simpa [hidx, hassoc] using hclimb
  · have hEqH : tz (done + 1) = c.height := by omega
    have hs : step c done left addr =
        (climbFrom c (c.origin + done) left 0 (tz (done + 1))
            (c.leafFn (afterLeaf c.mode c.base (c.origin + done))),
          left, addr') := by
      simp only [step]
      rw [hfold']
      simp [hklt]
    rw [hs]
    refine ⟨?_, ?_, hstab'⟩
    · intro j hj hbit
      have hjk : j < tz (done + 1) := by simpa [hEqH] using hj
      have hfalse := (tz_spec (done + 1) (by omega)).1 j hjk
      rw [hfalse] at hbit
      exact absurd hbit (Bool.false_ne_true)
    · right
      have hclimb' :
          climbFrom c (c.origin + done) left 0 (tz (done + 1))
              (c.leafFn (afterLeaf c.mode c.base (c.origin + done))) =
            recNode c.mode c.base c.leafFn c.hashFn
              ((c.origin + ((done + 1) - 2 ^ tz (done + 1))) >>> tz (done + 1))
              (tz (done + 1)) := by
        rw [hidx] at hclimb
        exact hclimb
      have hassoc : c.origin + (done + 1) - 2 ^ tz (done + 1) =
          c.origin + ((done + 1) - 2 ^ tz (done + 1)) :=
        Nat.add_sub_assoc hgePow _
      rw [← hassoc] at hclimb'
      simpa [hEqH] using hclimb'

/-- `done` leaves, each step using the offset it just finished. -/
def execN {α : Type} (c : Ctx α) : Nat → (Nat → α) → Adrs → Scan α
  | 0, left, addr => ⟨left, c.leafFn (afterLeaf c.mode c.base 0), addr⟩
  | n + 1, left, addr =>
      let s := execN c n left addr
      let (out, left, addr) := step c n s.left s.addr
      ⟨left, out, addr⟩

theorem exec_inv {α : Type} (c : Ctx α) (done : Nat) (hdone : done ≤ 2 ^ c.height)
    (horigin : c.origin % 2 ^ c.height = 0) :
    let initLeft := fun _ : Nat => c.leafFn (afterLeaf c.mode c.base 0)
    let s := execN c done initLeft c.base
    StackInv c done s.left ∧ LastInv c done s.last ∧ Stable c.mode c.base s.addr := by
  induction done with
  | zero =>
      refine ⟨?_, Or.inl rfl, stable_base _ _⟩
      intro j _ hbit
      simp [Nat.testBit_eq_decide_div_mod_eq] at hbit
  | succ done ih =>
      have ih := ih (by omega)
      have hdone' : done < 2 ^ c.height := by omega
      have hok :=
        step_ok c done (execN c done (fun _ => c.leafFn (afterLeaf c.mode c.base 0)) c.base).left
          (execN c done (fun _ => c.leafFn (afterLeaf c.mode c.base 0)) c.base).addr
          hdone' horigin ih.1 ih.2.2
      simpa [execN] using hok

/-- Iterative scan of the `2^height` leaves under `nodeIndex`. The model uses an
unbounded stack; it agrees with the spike's length-14 array whenever
`height ≤ 14`, because a merge stops by `height` and so never indexes past it. -/
theorem node_eq_rec {α : Type} (mode : Mode) (base : Adrs) (nodeIndex height : Nat)
    (leafFn : Adrs → α) (hashFn : Adrs → α → α → α) :
    (execN ⟨mode, base, height, nodeIndex <<< height, leafFn, hashFn⟩ (2 ^ height)
        (fun _ => leafFn (afterLeaf mode base 0)) base).last =
      recNode mode base leafFn hashFn nodeIndex height := by
  let c : Ctx α := ⟨mode, base, height, nodeIndex <<< height, leafFn, hashFn⟩
  have horigin : c.origin % 2 ^ height = 0 := by
    simpa [c] using shiftLeft_mod nodeIndex height
  have hinv := exec_inv c (2 ^ height) (Nat.le_refl _) horigin
  have htz : tz (2 ^ height) = height := tz_two_pow height
  have hne : 2 ^ height ≠ 0 := Nat.ne_of_gt (Nat.two_pow_pos _)
  rcases hinv.2.1 with hzero | hlast
  · exact absurd hzero hne
  · simpa [c, htz, Nat.add_sub_cancel, shiftRight_shiftLeft] using hlast

end SlhNode
