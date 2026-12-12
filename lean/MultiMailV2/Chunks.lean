import MultiMailV2.Canon

/-!
# MultiMail v2 Chunk Reassembly (`X-MM-Proof-1..n`)

Models exact chunk index validation and ordered reassembly from `src/proof/mm-proof.ts`
and proves:
1. `reassemble_accept_iff_exact` (T1): `reassemble n hs = some b` iff indices are duplicate-free,
   cover `{1..n}` exactly (no `0`, no `> n`, no gaps), and `b` equals the ordered concatenation.
2. `strip_any_chunk_rejects` (T1): Stripping any chunk from an exact set rejects (`none`).
3. `dup_chunk_rejects` (T1): Duplicating any chunk index rejects (`none`).
4. `extra_chunk_rejects` (T1): Adding any out-of-range chunk (`0` or `> n`) rejects (`none`).
5. `reorder_values_rejects_or_hash_fails` (T2): Swapping equal-length distinct values between
   two indices yields a distinct concatenation, which fails the manifest `h = H(bundle)` check
   under `HashScheme.collisionResistant`.
-/

namespace MultiMailV2

/-- A parsed `X-MM-Proof-<i>` chunk header `(index, unfoldedValue)`. -/
abbrev ChunkHeader := Nat × List Char

/-- Lookup the first chunk value with index `k`. -/
def findChunk (k : Nat) : List ChunkHeader → Option (List Char)
  | [] => none
  | (i, v) :: rest => if i == k then some v else findChunk k rest

/-- Extract the list of chunk indices. -/
def chunkIndices (hs : List ChunkHeader) : List Nat :=
  hs.map Prod.fst

/-- Check whether `k` appears in a `Nat` list. -/
def hasIndex (k : Nat) (idxs : List Nat) : Bool :=
  idxs.any (fun i => i == k)

/-- Check that a list of `Nat` has no duplicate elements. -/
def noDupIndices : List Nat → Bool
  | [] => true
  | x :: xs => !(hasIndex x xs) && noDupIndices xs

/-- Check that every index `i` satisfies `1 ≤ i ≤ n`. -/
def allInRange (n : Nat) (idxs : List Nat) : Bool :=
  idxs.all (fun i => decide (1 ≤ i ∧ i ≤ n))

/-- Collect chunks `start, start+1, ..., start+count-1` in strict ascending order. -/
def collectRange (hs : List ChunkHeader) : Nat → Nat → Option (List Char)
  | _, 0 => some []
  | start, count + 1 =>
    match findChunk start hs, collectRange hs (start + 1) count with
    | some v, some rest => some (v ++ rest)
    | _, _ => none

/-- Exact `X-MM-Proof-1..n` chunk reassembler (mirrors `reassembleMmProofChunks`). -/
def reassemble (n : Nat) (hs : List ChunkHeader) : Option (List Char) :=
  if n == 0 then none
  else
    let idxs := chunkIndices hs
    if noDupIndices idxs && allInRange n idxs then
      collectRange hs 1 n
    else
      none

/-- Structural specification of an exact chunk header set for `{1..n}`. -/
def ExactChunkSet (n : Nat) (hs : List ChunkHeader) : Prop :=
  n > 0 ∧
  (chunkIndices hs).Nodup ∧
  (∀ i ∈ chunkIndices hs, 1 ≤ i ∧ i ≤ n) ∧
  (∀ k, 1 ≤ k → k ≤ n → k ∈ chunkIndices hs)

private theorem hasIndex_iff (k : Nat) (xs : List Nat) :
    hasIndex k xs = true ↔ k ∈ xs := by
  induction xs with
  | nil => simp [hasIndex]
  | cons x xs ih =>
    simp only [hasIndex, List.any_cons, Bool.or_eq_true, beq_iff_eq, List.mem_cons]
    constructor
    · intro h
      cases h with
      | inl heq => exact Or.inl heq.symm
      | inr hrest => exact Or.inr (ih.mp hrest)
    · intro h
      cases h with
      | inl heq => exact Or.inl heq.symm
      | inr hrest => exact Or.inr (ih.mpr hrest)

private theorem noDupIndices_iff (xs : List Nat) :
    noDupIndices xs = true ↔ xs.Nodup := by
  induction xs with
  | nil => simp [noDupIndices]
  | cons x xs ih =>
    simp only [noDupIndices, Bool.and_eq_true, Bool.not_eq_true', List.nodup_cons]
    constructor
    · intro ⟨hnot, hrest⟩
      refine ⟨?_, ih.mp hrest⟩
      intro hmem
      have htrue := (hasIndex_iff x xs).mpr hmem
      rw [hnot] at htrue
      cases htrue
    · intro ⟨hnot, hrest⟩
      refine ⟨?_, ih.mpr hrest⟩
      cases h : hasIndex x xs with
      | false => rfl
      | true => exact absurd ((hasIndex_iff x xs).mp h) hnot

private theorem allInRange_iff (n : Nat) (xs : List Nat) :
    allInRange n xs = true ↔ ∀ i ∈ xs, 1 ≤ i ∧ i ≤ n := by
  simp [allInRange, List.all_eq_true]

private theorem findChunk_isSome_iff (k : Nat) (hs : List ChunkHeader) :
    (findChunk k hs).isSome = true ↔ k ∈ chunkIndices hs := by
  induction hs with
  | nil => simp [findChunk, chunkIndices]
  | cons p rest ih =>
    rcases p with ⟨i, v⟩
    simp only [findChunk, chunkIndices, List.map_cons, List.mem_cons]
    by_cases heq : i = k
    · subst heq
      simp
    · have hbeq : (i == k) = false := beq_false_of_ne heq
      rw [if_neg (by simp [hbeq])]
      rw [ih]
      simp [chunkIndices, Ne.symm heq]

private theorem collectRange_isSome_iff (hs : List ChunkHeader) (start count : Nat) :
    (collectRange hs start count).isSome = true ↔
    (∀ k, start ≤ k → k < start + count → k ∈ chunkIndices hs) := by
  induction count generalizing start with
  | zero =>
    simp only [collectRange, Option.isSome_some, true_iff]
    intro k h1 h2
    omega
  | succ c ih =>
    simp only [collectRange]
    constructor
    · intro hsome k hge hlt
      cases hf : findChunk start hs with
      | none => rw [hf] at hsome; simp at hsome
      | some v =>
        cases hr : collectRange hs (start + 1) c with
        | none => rw [hf, hr] at hsome; simp at hsome
        | some rest =>
          by_cases hks : k = start
          · subst hks
            exact (findChunk_isSome_iff k hs).mp (by simp [hf])
          · have hge' : start + 1 ≤ k := by omega
            have hlt' : k < (start + 1) + c := by omega
            exact (ih (start + 1)).mp (by simp [hr]) k hge' hlt'
    · intro hall
      have hfirst : (findChunk start hs).isSome = true :=
        (findChunk_isSome_iff start hs).mpr (hall start (Nat.le_refl _) (by omega))
      have hrest : (collectRange hs (start + 1) c).isSome = true :=
        (ih (start + 1)).mpr (fun k h1 h2 => hall k (by omega) (by omega))
      cases hf : findChunk start hs with
      | none => rw [hf] at hfirst; cases hfirst
      | some v =>
        cases hr : collectRange hs (start + 1) c with
        | none => rw [hr] at hrest; cases hrest
        | some rest => simp

/--
**T1 Theorem (`reassemble_accept_iff_exact`):**
`reassemble n hs = some b` if and only if `hs` has an exact chunk index set `{1..n}`
(non-empty, duplicate-free, bounded to `1..n`, no gaps) and `b` is the exact ordered concatenation.
-/
theorem reassemble_accept_iff_exact (n : Nat) (hs : List ChunkHeader) (b : List Char) :
    reassemble n hs = some b ↔ ExactChunkSet n hs ∧ collectRange hs 1 n = some b := by
  unfold reassemble ExactChunkSet
  constructor
  · intro h
    split at h
    · cases h
    · rename_i hne0
      have hnpos : n > 0 := by
        have : n ≠ 0 := by simpa using hne0
        omega
      dsimp only at h
      split at h
      · rename_i hcond
        simp only [Bool.and_eq_true] at hcond
        have hnodup := (noDupIndices_iff _).mp hcond.1
        have hrange := (allInRange_iff n _).mp hcond.2
        have hcov : ∀ k, 1 ≤ k → k ≤ n → k ∈ chunkIndices hs := by
          intro k h1 h2
          have hsome : (collectRange hs 1 n).isSome = true := by simp [h]
          exact (collectRange_isSome_iff hs 1 n).mp hsome k h1 (by omega)
        exact ⟨⟨hnpos, hnodup, hrange, hcov⟩, h⟩
      · cases h
  · intro ⟨⟨hnpos, hnodup, hrange, _⟩, hcoll⟩
    have hne0 : (n == 0) = false := beq_false_of_ne (by omega)
    have h1 : noDupIndices (chunkIndices hs) = true := (noDupIndices_iff _).mpr hnodup
    have h2 : allInRange n (chunkIndices hs) = true := (allInRange_iff n _).mpr hrange
    simp [hne0, h1, h2, hcoll]

/--
**T1 Corollary (`strip_any_chunk_rejects`):**
Removing any chunk `(k, v)` from an exact chunk set leaves index `k` missing and
causes `reassemble n` to reject (`none`).
-/
theorem strip_any_chunk_rejects (n : Nat) (pre post : List ChunkHeader) (k : Nat) (v : List Char)
    (hexact : ExactChunkSet n (pre ++ (k, v) :: post)) :
    reassemble n (pre ++ post) = none := by
  cases h : reassemble n (pre ++ post) with
  | none => rfl
  | some b =>
    have ⟨hex', _⟩ := (reassemble_accept_iff_exact n (pre ++ post) b).mp h
    have hk_in_full : k ∈ chunkIndices (pre ++ (k, v) :: post) := by
      simp [chunkIndices]
    have hk_bounds := hexact.2.2.1 k hk_in_full
    have hk_in_stripped : k ∈ chunkIndices (pre ++ post) := hex'.2.2.2 k hk_bounds.1 hk_bounds.2
    have hnodup_full : (chunkIndices pre ++ k :: chunkIndices post).Nodup := by
      simpa [chunkIndices] using hexact.2.1
    have hk_not_in_rest : k ∉ chunkIndices pre ++ chunkIndices post := by
      have hsplit := List.nodup_append.mp hnodup_full
      intro hmem
      rcases List.mem_append.mp hmem with hl | hr
      · exact hsplit.2.2 k hl k (List.mem_cons_self ..) rfl
      · exact (List.nodup_cons.mp hsplit.2.1).1 hr
    have hmem_app : k ∈ chunkIndices pre ++ chunkIndices post := by
      simpa [chunkIndices] using hk_in_stripped
    exact absurd hmem_app hk_not_in_rest

/--
**T1 Corollary (`dup_chunk_rejects`):**
Adding a duplicate chunk index `k` to a header list already containing `k` causes `reassemble n`
to reject (`none`).
-/
theorem dup_chunk_rejects (n : Nat) (hs : List ChunkHeader) (k : Nat) (v : List Char)
    (hmem : k ∈ chunkIndices hs) :
    reassemble n ((k, v) :: hs) = none := by
  cases h : reassemble n ((k, v) :: hs) with
  | none => rfl
  | some b =>
    have ⟨hex, _⟩ := (reassemble_accept_iff_exact n ((k, v) :: hs) b).mp h
    have hnodup : (k :: chunkIndices hs).Nodup := by simpa [chunkIndices] using hex.2.1
    exact absurd hmem (List.nodup_cons.mp hnodup).1

/--
**T1 Corollary (`extra_chunk_rejects`):**
Including any chunk with index `k = 0` or `k > n` causes `reassemble n` to reject (`none`).
-/
theorem extra_chunk_rejects (n : Nat) (hs : List ChunkHeader) (k : Nat) (v : List Char)
    (hout : k = 0 ∨ k > n) :
    reassemble n ((k, v) :: hs) = none := by
  cases h : reassemble n ((k, v) :: hs) with
  | none => rfl
  | some b =>
    have ⟨hex, _⟩ := (reassemble_accept_iff_exact n ((k, v) :: hs) b).mp h
    have hk_bounds := hex.2.2.1 k (by simp [chunkIndices])
    omega

/-- Concatenation of an array/list of chunk values in index order. -/
def concatChunks (chunks : List (List Char)) : List Char :=
  chunks.foldr (· ++ ·) []

private theorem concatChunks_cons (c : List Char) (cs : List (List Char)) :
    concatChunks (c :: cs) = c ++ concatChunks cs := rfl

private theorem append_eq_of_same_len {a1 a2 b1 b2 : List Char}
    (hlen : a1.length = a2.length) (heq : a1 ++ b1 = a2 ++ b2) :
    a1 = a2 ∧ b1 = b2 := by
  induction a1 generalizing a2 with
  | nil =>
    cases a2 with
    | nil => exact ⟨rfl, heq⟩
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    cases a2 with
    | nil => simp at hlen
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at heq
      simp only [List.length_cons, Nat.succ.injEq] at hlen
      have ⟨hxs, hb⟩ := ih hlen heq.2
      exact ⟨by rw [heq.1, hxs], hb⟩

/--
**T2 Theorem (`reorder_values_rejects_or_hash_fails` — witness-producing collision reduction):**
For ANY hash function `hash` (including finite SHA-256), given two chunk sequences that agree
up to a position where equal-length chunks `a` and `b` appear, if the manifest hash check
`hash (concatChunks xs) = hash (concatChunks ys)` passes, then either `a = b` OR the two
concatenated bundles form an explicit `IsCollision` witness for `hash`.
-/
theorem reorder_values_rejects_or_hash_fails {Digest : Type} (hash : List Char → Digest)
    (pre : List (List Char)) (a b : List Char) (post1 post2 : List (List Char))
    (hlen : a.length = b.length)
    (hHash : hash (concatChunks (pre ++ a :: post1)) =
             hash (concatChunks (pre ++ b :: post2))) :
    a = b ∨
    IsCollision hash (concatChunks (pre ++ a :: post1)) (concatChunks (pre ++ b :: post2)) := by
  by_cases hEq : concatChunks (pre ++ a :: post1) = concatChunks (pre ++ b :: post2)
  · left
    have hDist : ∀ p (s : List (List Char)),
        concatChunks (p ++ s) = concatChunks p ++ concatChunks s := by
      intro p s
      induction p with
      | nil => rfl
      | cons c cs ih =>
        simp only [List.cons_append, concatChunks_cons, ih, List.append_assoc]
    rw [hDist pre (a :: post1), hDist pre (b :: post2)] at hEq
    have hTail : concatChunks (a :: post1) = concatChunks (b :: post2) :=
      List.append_cancel_left hEq
    simp only [concatChunks_cons] at hTail
    exact (append_eq_of_same_len hlen hTail).1
  · exact Or.inr ⟨hEq, hHash⟩

end MultiMailV2
