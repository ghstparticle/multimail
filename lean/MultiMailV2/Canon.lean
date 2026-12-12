/-!
# MultiMail v2 Canonical Message Encoding (`layr0-mm-msg-v2`)

Proves:
1. `canon_fields_injective` (T1): Under the field separator guards enforced by
   `src/proof/canon.ts` (no `\n` in any field, no `,` in any `To`/`Cc` element),
   `canonMsg` is injective over `(mmMsgId, fromAddr, sort(to), sort(cc), subject, iat, bodyHash)`.
2. `canon_to_order_invariant` (T1): `canonMsg` is invariant under arbitrary permutations of `to`.
3. `canon_cc_order_invariant` (T1): `canonMsg` is invariant under arbitrary permutations of `cc`.
4. `msg_binding` (T2): Under an abstract collision-resistant `HashScheme` (structure field,
   never a Lean `axiom`), equal `msg` hashes imply equal canonical field tuples.
-/

namespace MultiMailV2

/-- Validated email canonicalization inputs (mirroring `EmailMessageHeadersV4` after decoding). -/
structure CanonEmail where
  mmMsgId  : List Char
  fromAddr : List Char
  toList   : List (List Char)
  ccList   : List (List Char)
  subject  : List Char
  iat      : Nat
  bodyHex  : List Char
  deriving DecidableEq, Repr

/-- Character-list lexicographic order (`≤`) used to sort `To` and `Cc` deterministically. -/
def charListLe : List Char → List Char → Bool
  | [], _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs =>
    if a.toNat < b.toNat then true
    else if b.toNat < a.toNat then false
    else charListLe as bs

private theorem charListLe_refl (xs : List Char) : charListLe xs xs = true := by
  induction xs with
  | nil => rfl
  | cons a as ih =>
    simp [charListLe, ih]

private theorem char_eq_of_toNat_eq {a b : Char} (h : a.toNat = b.toNat) : a = b := by
  cases a with | mk va _ =>
  cases b with | mk vb _ =>
  cases va with | ofBitVec bva =>
  cases vb with | ofBitVec bvb =>
  have hbv : bva = bvb := BitVec.eq_of_toNat_eq (by simpa [Char.toNat, UInt32.toNat] using h)
  subst hbv
  rfl

private theorem charListLe_antisymm : ∀ {xs ys : List Char},
    charListLe xs ys = true → charListLe ys xs = true → xs = ys
  | [], [], _, _ => rfl
  | [], _ :: _, _, h => by simp [charListLe] at h
  | _ :: _, [], h, _ => by simp [charListLe] at h
  | a :: as, b :: bs, h1, h2 => by
    simp only [charListLe] at h1 h2
    by_cases hlt : a.toNat < b.toNat
    · have hnot : ¬ (b.toNat < a.toNat) := Nat.not_lt.mpr (Nat.le_of_lt hlt)
      simp [hlt, hnot] at h2
    · by_cases hgt : b.toNat < a.toNat
      · simp [hlt, hgt] at h1
      · have heq : a = b :=
          char_eq_of_toNat_eq (Nat.le_antisymm (Nat.not_lt.mp hgt) (Nat.not_lt.mp hlt))
        subst heq
        simp [hlt] at h1 h2
        exact congrArg (a :: ·) (charListLe_antisymm h1 h2)

private theorem charListLe_total (xs ys : List Char) :
    charListLe xs ys = true ∨ charListLe ys xs = true := by
  induction xs generalizing ys with
  | nil => exact Or.inl rfl
  | cons a as ih =>
    cases ys with
    | nil => exact Or.inr rfl
    | cons b bs =>
      simp only [charListLe]
      by_cases hlt : a.toNat < b.toNat
      · exact Or.inl (by simp [hlt])
      · by_cases hgt : b.toNat < a.toNat
        · exact Or.inr (by simp [hgt])
        · simp [hlt, hgt]
          exact ih bs

private theorem charListLe_trans : ∀ {xs ys zs : List Char},
    charListLe xs ys = true → charListLe ys zs = true → charListLe xs zs = true
  | [], _, _, _, _ => rfl
  | _ :: _, [], _, h, _ => by simp [charListLe] at h
  | _ :: _, _ :: _, [], _, h => by simp [charListLe] at h
  | a :: as, b :: bs, c :: cs, h1, h2 => by
    simp only [charListLe] at h1 h2 ⊢
    by_cases hab : a.toNat < b.toNat
    · by_cases hbc : b.toNat < c.toNat
      · have hac : a.toNat < c.toNat := Nat.lt_trans hab hbc
        simp [hac]
      · by_cases hcb : c.toNat < b.toNat
        · simp [hbc, hcb] at h2
        · have heq : b.toNat = c.toNat := Nat.le_antisymm (Nat.not_lt.mp hcb) (Nat.not_lt.mp hbc)
          have hac : a.toNat < c.toNat := heq ▸ hab
          simp [hac]
    · by_cases hba : b.toNat < a.toNat
      · simp [hab, hba] at h1
      · have heqab : a.toNat = b.toNat := Nat.le_antisymm (Nat.not_lt.mp hba) (Nat.not_lt.mp hab)
        simp [hab, hba] at h1
        by_cases hbc : b.toNat < c.toNat
        · have hac : a.toNat < c.toNat := heqab ▸ hbc
          simp [hac]
        · by_cases hcb : c.toNat < b.toNat
          · simp [hbc, hcb] at h2
          · have hac : ¬ (a.toNat < c.toNat) := heqab ▸ hbc
            have hca : ¬ (c.toNat < a.toNat) := heqab ▸ hcb
            simp [hbc, hcb] at h2
            simp [hac, hca]
            exact charListLe_trans h1 h2

/-- Deterministic insertion sort over `List (List Char)`. -/
def insertSorted (x : List Char) : List (List Char) → List (List Char)
  | [] => [x]
  | y :: ys => if charListLe x y then x :: y :: ys else y :: insertSorted x ys

def sortAddrs : List (List Char) → List (List Char)
  | [] => []
  | x :: xs => insertSorted x (sortAddrs xs)

/-- Pairwise sorted predicate for `charListLe`. -/
def IsSorted : List (List Char) → Prop
  | [] => True
  | [_] => True
  | x :: y :: rest => charListLe x y = true ∧ IsSorted (y :: rest)

private theorem isSorted_head_le_all {x : List Char} {xs : List (List Char)}
    (hs : IsSorted (x :: xs)) : ∀ y ∈ xs, charListLe x y = true := by
  induction xs generalizing x with
  | nil => intro y hy; cases hy
  | cons z zs ih =>
    intro y hy
    rcases hs with ⟨hxz, hzs⟩
    cases hy with
    | head => exact hxz
    | tail _ hmem =>
      exact charListLe_trans hxz (ih hzs y hmem)

private theorem insertSorted_isSorted (x : List Char) {xs : List (List Char)}
    (hs : IsSorted xs) : IsSorted (insertSorted x xs) := by
  induction xs with
  | nil => trivial
  | cons y ys ih =>
    simp only [insertSorted]
    split
    · rename_i hxy
      exact ⟨hxy, hs⟩
    · rename_i hnxy
      have hyx : charListLe y x = true := by
        cases charListLe_total x y with
        | inl h => exact absurd h hnxy
        | inr h => exact h
      cases ys with
      | nil =>
        simp only [insertSorted, IsSorted]
        exact ⟨hyx, trivial⟩
      | cons z zs =>
        rcases hs with ⟨hyz, hzs⟩
        have ih' := ih hzs
        simp only [insertSorted] at ih' ⊢
        by_cases hxz : charListLe x z = true
        · simp only [hxz, ↓reduceIte] at ih' ⊢
          exact ⟨hyx, ih'⟩
        · simp only [hxz, Bool.false_eq_true, ↓reduceIte] at ih' ⊢
          exact ⟨hyz, ih'⟩

private theorem sortAddrs_isSorted (xs : List (List Char)) : IsSorted (sortAddrs xs) := by
  induction xs with
  | nil => trivial
  | cons x xs ih => exact insertSorted_isSorted x ih

private theorem insertSorted_perm (x : List Char) (xs : List (List Char)) :
    List.Perm (insertSorted x xs) (x :: xs) := by
  induction xs with
  | nil => exact List.Perm.refl _
  | cons y ys ih =>
    simp only [insertSorted]
    split
    · exact List.Perm.refl _
    · exact (List.Perm.cons y ih).trans (List.Perm.swap x y ys)

private theorem sortAddrs_perm (xs : List (List Char)) : List.Perm (sortAddrs xs) xs := by
  induction xs with
  | nil => exact List.Perm.refl _
  | cons x xs ih =>
    exact (insertSorted_perm x (sortAddrs xs)).trans (List.Perm.cons x ih)

private theorem sorted_perm_eq : ∀ {xs ys : List (List Char)},
    IsSorted xs → IsSorted ys → List.Perm xs ys → xs = ys
  | [], [], _, _, _ => rfl
  | [], _ :: _, _, _, hp => by
    have hlen := hp.length_eq
    simp at hlen
  | _ :: _, [], _, _, hp => by
    have hlen := hp.length_eq
    simp at hlen
  | x :: xs, y :: ys, hxs, hys, hp => by
    have hx_in : x ∈ y :: ys := hp.subset (List.mem_cons_self ..)
    have hy_in : y ∈ x :: xs := hp.symm.subset (List.mem_cons_self ..)
    have hxy : charListLe x y = true := by
      cases hy_in with
      | head => exact charListLe_refl _
      | tail _ hmem => exact isSorted_head_le_all hxs y hmem
    have hyx : charListLe y x = true := by
      cases hx_in with
      | head => exact charListLe_refl _
      | tail _ hmem => exact isSorted_head_le_all hys x hmem
    have hEq : x = y := charListLe_antisymm hxy hyx
    have hTailPerm : List.Perm xs ys := (List.perm_cons x).mp (hEq ▸ hp)
    have hxs' : IsSorted xs := by
      cases xs with
      | nil => trivial
      | cons _ _ => exact hxs.2
    have hys' : IsSorted ys := by
      cases ys with
      | nil => trivial
      | cons _ _ => exact hys.2
    have hTailEq := sorted_perm_eq hxs' hys' hTailPerm
    rw [hEq, hTailEq]

/-- Sorting is invariant under arbitrary list permutations (`List.Perm`). -/
theorem sortAddrs_perm_eq {xs ys : List (List Char)} (h : List.Perm xs ys) :
    sortAddrs xs = sortAddrs ys := by
  have hp : List.Perm (sortAddrs xs) (sortAddrs ys) :=
    (sortAddrs_perm xs).trans (h.trans (sortAddrs_perm ys).symm)
  exact sorted_perm_eq (sortAddrs_isSorted xs) (sortAddrs_isSorted ys) hp

/-- Join a list of character lists with a delimiter character `sep`. -/
def joinWith (sep : Char) : List (List Char) → List Char
  | [] => []
  | [x] => x
  | x :: y :: rest => x ++ sep :: joinWith sep (y :: rest)

private theorem sep_not_mem_append {sep : Char} {a b : List Char}
    (ha : sep ∉ a) (hb : sep ∉ b) : sep ∉ (a ++ b) := by
  intro h
  rcases List.mem_append.mp h with h1 | h2
  · exact ha h1
  · exact hb h2

/-- Prefix-free lemma: if `a ++ sep :: r1 = b ++ sep :: r2` and `sep ∉ a`, `sep ∉ b`, then `a = b ∧ r1 = r2`. -/
theorem split_on_sep_inj {sep : Char} :
    ∀ {a b r1 r2 : List Char},
      sep ∉ a → sep ∉ b →
      a ++ sep :: r1 = b ++ sep :: r2 →
      a = b ∧ r1 = r2
  | [], [], r1, r2, _, _, h => by
    simp only [List.nil_append, List.cons.injEq] at h
    exact ⟨rfl, h.2⟩
  | [], b :: bs, _, _, _, hb, h => by
    simp only [List.nil_append, List.cons_append, List.cons.injEq] at h
    exact absurd (h.1 ▸ List.mem_cons_self ..) hb
  | a :: as, [], _, _, ha, _, h => by
    simp only [List.nil_append, List.cons_append, List.cons.injEq] at h
    exact absurd (h.1.symm ▸ List.mem_cons_self ..) ha
  | a :: as, b :: bs, r1, r2, ha, hb, h => by
    simp only [List.cons_append, List.cons.injEq] at h
    have ha' : sep ∉ as := fun hm => ha (List.mem_cons_of_mem a hm)
    have hb' : sep ∉ bs := fun hm => hb (List.mem_cons_of_mem b hm)
    have ⟨ht, hr⟩ := split_on_sep_inj ha' hb' h.2
    exact ⟨by rw [h.1, ht], hr⟩

private theorem joinWith_not_mem {sep c : Char} (hne : sep ≠ c) :
    ∀ {xs : List (List Char)}, (∀ x ∈ xs, c ∉ x) → c ∉ joinWith sep xs
  | [], _ => by simp [joinWith]
  | [x], hx => hx x (List.mem_cons_self ..)
  | x :: y :: rest, hx => by
    simp only [joinWith]
    apply sep_not_mem_append
    · exact hx x (List.mem_cons_self ..)
    · intro hmem
      cases hmem with
      | head => exact hne rfl
      | tail _ hrest =>
        exact joinWith_not_mem hne (fun z hz => hx z (List.mem_cons_of_mem x hz)) hrest

/-- Comma-joined non-empty, comma-free lists are injective (`joinWith ','`). -/
theorem joinWith_inj {sep : Char} :
    ∀ {xs ys : List (List Char)},
      (∀ x ∈ xs, x ≠ [] ∧ sep ∉ x) →
      (∀ y ∈ ys, y ≠ [] ∧ sep ∉ y) →
      joinWith sep xs = joinWith sep ys →
      xs = ys
  | [], [], _, _, _ => rfl
  | [], [y], _, hy, h => by
    simp only [joinWith] at h
    exact absurd h.symm (hy y (List.mem_cons_self ..)).1
  | [], y :: z :: ys, _, hy, h => by
    simp only [joinWith] at h
    have hyne := (hy y (List.mem_cons_self ..)).1
    cases y with
    | nil => exact absurd rfl hyne
    | cons _ _ => simp at h
  | [x], [], hx, _, h => by
    simp only [joinWith] at h
    exact absurd h (hx x (List.mem_cons_self ..)).1
  | x :: y :: xs, [], hx, _, h => by
    simp only [joinWith] at h
    have hxne := (hx x (List.mem_cons_self ..)).1
    cases x with
    | nil => exact absurd rfl hxne
    | cons _ _ => simp at h
  | [x], [y], _, _, h => by
    simp only [joinWith] at h
    exact congrArg (fun v => [v]) h
  | [x], y :: z :: ys, hx, _, h => by
    simp only [joinWith] at h
    have hsep_in : sep ∈ x := by
      rw [h]
      exact List.mem_append_right y (List.mem_cons_self ..)
    exact absurd hsep_in (hx x (List.mem_cons_self ..)).2
  | x :: y :: xs, [w], _, hw, h => by
    simp only [joinWith] at h
    have hsep_in : sep ∈ w := by
      rw [← h]
      exact List.mem_append_right x (List.mem_cons_self ..)
    exact absurd hsep_in (hw w (List.mem_cons_self ..)).2
  | x :: y :: xs, u :: v :: ys, hx, hy, h => by
    simp only [joinWith] at h
    have hxn := (hx x (List.mem_cons_self ..)).2
    have hun := (hy u (List.mem_cons_self ..)).2
    have ⟨hxu, hrest⟩ := split_on_sep_inj hxn hun h
    have hx' : ∀ a ∈ y :: xs, a ≠ [] ∧ sep ∉ a := fun a ha => hx a (List.mem_cons_of_mem x ha)
    have hy' : ∀ b ∈ v :: ys, b ≠ [] ∧ sep ∉ b := fun b hb => hy b (List.mem_cons_of_mem u hb)
    have htail := joinWith_inj hx' hy' hrest
    rw [hxu, htail]

/-- Exact decimal representation of `Nat` as ASCII digit characters (`Nat.toDigits 10 n`). -/
def natDigits (n : Nat) : List Char :=
  Nat.toDigits 10 n

private theorem digitChar_not_newline (d : Nat) (hd : d < 10) : Nat.digitChar d ≠ '\n' := by
  match d with
  | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 => decide
  | k + 10 => omega

private theorem nat_toDigitsCore_mem_digits (fuel n : Nat) (acc : List Char)
    (hacc : ∀ c ∈ acc, c ≠ '\n') :
    ∀ c ∈ Nat.toDigitsCore 10 fuel n acc, c ≠ '\n' := by
  induction fuel generalizing n acc with
  | zero => exact hacc
  | succ f ih =>
    simp only [Nat.toDigitsCore]
    have hd_ne : Nat.digitChar (n % 10) ≠ '\n' :=
      digitChar_not_newline (n % 10) (Nat.mod_lt n (by decide))
    have hacc' : ∀ c ∈ Nat.digitChar (n % 10) :: acc, c ≠ '\n' := by
      intro c hc
      cases hc with
      | head => exact hd_ne
      | tail _ hm => exact hacc c hm
    split
    · exact hacc'
    · exact ih (n / 10) (Nat.digitChar (n % 10) :: acc) hacc'

private theorem natDigits_no_newline (n : Nat) : '\n' ∉ natDigits n := by
  intro h
  have hall : ∀ c ∈ Nat.toDigits 10 n, c ≠ '\n' := by
    unfold Nat.toDigits
    exact nat_toDigitsCore_mem_digits (n + 1) n [] (fun _ hm => by cases hm)
  exact hall '\n' h rfl

private def parseDigit (c : Char) : Nat :=
  c.toNat - '0'.toNat

private def evalDigits (acc : Nat) : List Char → Nat
  | [] => acc
  | c :: cs => evalDigits (acc * 10 + parseDigit c) cs

private theorem parseDigit_digitChar (d : Nat) (hd : d < 10) :
    parseDigit (Nat.digitChar d) = d := by
  match d with
  | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 => decide
  | k + 10 => omega

private theorem evalDigits_append (acc : Nat) (xs ys : List Char) :
    evalDigits acc (xs ++ ys) = evalDigits (evalDigits acc xs) ys := by
  induction xs generalizing acc with
  | nil => rfl
  | cons c cs ih => exact ih (acc * 10 + parseDigit c)

private theorem toDigitsCore_eq_append (fuel n : Nat) (acc : List Char) :
    Nat.toDigitsCore 10 fuel n acc = Nat.toDigitsCore 10 fuel n [] ++ acc := by
  induction fuel generalizing n acc with
  | zero => simp [Nat.toDigitsCore]
  | succ f ih =>
    simp only [Nat.toDigitsCore]
    split
    · rfl
    · rw [ih (n / 10) (Nat.digitChar (n % 10) :: acc),
          ih (n / 10) [Nat.digitChar (n % 10)]]
      simp [List.append_assoc]

private theorem evalDigits_toDigitsCore (fuel n : Nat) (h : n < fuel) :
    evalDigits 0 (Nat.toDigitsCore 10 fuel n []) = n := by
  induction fuel generalizing n with
  | zero => omega
  | succ f ih =>
    rw [Nat.toDigitsCore]
    split
    · rename_i hdiv
      have hlt : n < 10 := by omega
      have hmod : n % 10 = n := Nat.mod_eq_of_lt hlt
      rw [hmod]
      dsimp only [evalDigits]
      rw [parseDigit_digitChar n hlt]
      omega
    · rename_i hdiv
      rw [toDigitsCore_eq_append f (n / 10) [Nat.digitChar (n % 10)]]
      rw [evalDigits_append]
      have hltf : n / 10 < f := by omega
      rw [ih (n / 10) hltf]
      have hmodlt : n % 10 < 10 := Nat.mod_lt n (by decide)
      dsimp only [evalDigits]
      rw [parseDigit_digitChar (n % 10) hmodlt]
      omega

theorem natDigits_inj {a b : Nat} (h : natDigits a = natDigits b) : a = b := by
  have ha : evalDigits 0 (natDigits a) = a :=
    evalDigits_toDigitsCore (a + 1) a (Nat.lt_succ_self a)
  have hb : evalDigits 0 (natDigits b) = b :=
    evalDigits_toDigitsCore (b + 1) b (Nat.lt_succ_self b)
  rw [← ha, ← hb, h]

/-- Validation predicate mirroring `buildCanonicalMessagePreimageV4` in `src/proof/canon.ts`. -/
structure ValidCanonEmail (e : CanonEmail) : Prop where
  msgId_no_nl   : '\n' ∉ e.mmMsgId
  from_no_nl    : '\n' ∉ e.fromAddr
  to_valid      : ∀ x ∈ e.toList, x ≠ [] ∧ '\n' ∉ x ∧ ',' ∉ x
  cc_valid      : ∀ x ∈ e.ccList, x ≠ [] ∧ '\n' ∉ x ∧ ',' ∉ x
  subject_no_nl : '\n' ∉ e.subject
  body_no_nl    : '\n' ∉ e.bodyHex

/-- Exact `layr0-mm-msg-v2` canonical preimage byte/char encoding (§5.6). -/
def canonMsg (e : CanonEmail) : List Char :=
  "layr0-mm-msg-v2".toList ++ '\n' ::
  "mm-msg-id=".toList ++ e.mmMsgId ++ '\n' ::
  "from=".toList ++ e.fromAddr ++ '\n' ::
  "to=".toList ++ joinWith ',' (sortAddrs e.toList) ++ '\n' ::
  "cc=".toList ++ joinWith ',' (sortAddrs e.ccList) ++ '\n' ::
  "subject=".toList ++ e.subject ++ '\n' ::
  "iat=".toList ++ natDigits e.iat ++ '\n' ::
  "body=".toList ++ e.bodyHex ++ ['\n']

private theorem append_cancel_left {α : Type} : ∀ {p x y : List α}, p ++ x = p ++ y → x = y
  | [], _, _, h => h
  | _ :: _, _, _, h => append_cancel_left (List.cons.inj h).2

private theorem valid_sortAddrs {xs : List (List Char)}
    (hv : ∀ x ∈ xs, x ≠ [] ∧ '\n' ∉ x ∧ ',' ∉ x) :
    ∀ x ∈ sortAddrs xs, x ≠ [] ∧ '\n' ∉ x ∧ ',' ∉ x := by
  intro x hx
  exact hv x ((sortAddrs_perm xs).subset hx)

/--
**T1 Theorem (`canon_fields_injective`):**
If two validated `CanonEmail` records produce the same `canonMsg` preimage, then every
canonical field (`mmMsgId`, `fromAddr`, sorted `toList`, sorted `ccList`, `subject`, `iat`,
`bodyHex`) is equal.
-/
theorem canon_fields_injective {a b : CanonEmail}
    (ha : ValidCanonEmail a) (hb : ValidCanonEmail b)
    (heq : canonMsg a = canonMsg b) :
    a.mmMsgId = b.mmMsgId ∧
    a.fromAddr = b.fromAddr ∧
    sortAddrs a.toList = sortAddrs b.toList ∧
    sortAddrs a.ccList = sortAddrs b.ccList ∧
    a.subject = b.subject ∧
    a.iat = b.iat ∧
    a.bodyHex = b.bodyHex := by
  unfold canonMsg at heq
  simp only [List.append_assoc] at heq
  have h1 := append_cancel_left (p := "layr0-mm-msg-v2".toList ++ '\n' :: "mm-msg-id=".toList)
    (by simpa [List.append_assoc] using heq)
  have ⟨hMsgId, h2⟩ := split_on_sep_inj ha.msgId_no_nl hb.msgId_no_nl h1
  have h3 := append_cancel_left (p := "from=".toList) h2
  have ⟨hFrom, h4⟩ := split_on_sep_inj ha.from_no_nl hb.from_no_nl h3
  have h5 := append_cancel_left (p := "to=".toList) h4
  have haToNoNl : '\n' ∉ joinWith ',' (sortAddrs a.toList) :=
    joinWith_not_mem (by decide) (fun x hx => (valid_sortAddrs ha.to_valid x hx).2.1)
  have hbToNoNl : '\n' ∉ joinWith ',' (sortAddrs b.toList) :=
    joinWith_not_mem (by decide) (fun x hx => (valid_sortAddrs hb.to_valid x hx).2.1)
  have ⟨hToJoined, h6⟩ := split_on_sep_inj haToNoNl hbToNoNl h5
  have hTo : sortAddrs a.toList = sortAddrs b.toList :=
    joinWith_inj
      (fun x hx => ⟨(valid_sortAddrs ha.to_valid x hx).1, (valid_sortAddrs ha.to_valid x hx).2.2⟩)
      (fun x hx => ⟨(valid_sortAddrs hb.to_valid x hx).1, (valid_sortAddrs hb.to_valid x hx).2.2⟩)
      hToJoined
  have h7 := append_cancel_left (p := "cc=".toList) h6
  have haCcNoNl : '\n' ∉ joinWith ',' (sortAddrs a.ccList) :=
    joinWith_not_mem (by decide) (fun x hx => (valid_sortAddrs ha.cc_valid x hx).2.1)
  have hbCcNoNl : '\n' ∉ joinWith ',' (sortAddrs b.ccList) :=
    joinWith_not_mem (by decide) (fun x hx => (valid_sortAddrs hb.cc_valid x hx).2.1)
  have ⟨hCcJoined, h8⟩ := split_on_sep_inj haCcNoNl hbCcNoNl h7
  have hCc : sortAddrs a.ccList = sortAddrs b.ccList :=
    joinWith_inj
      (fun x hx => ⟨(valid_sortAddrs ha.cc_valid x hx).1, (valid_sortAddrs ha.cc_valid x hx).2.2⟩)
      (fun x hx => ⟨(valid_sortAddrs hb.cc_valid x hx).1, (valid_sortAddrs hb.cc_valid x hx).2.2⟩)
      hCcJoined
  have h9 := append_cancel_left (p := "subject=".toList) h8
  have ⟨hSubj, h10⟩ := split_on_sep_inj ha.subject_no_nl hb.subject_no_nl h9
  have h11 := append_cancel_left (p := "iat=".toList) h10
  have ⟨hIatStr, h12⟩ := split_on_sep_inj (natDigits_no_newline a.iat) (natDigits_no_newline b.iat) h11
  have hIat : a.iat = b.iat := natDigits_inj hIatStr
  have h13 := append_cancel_left (p := "body=".toList) h12
  have ⟨hBody, _⟩ := split_on_sep_inj ha.body_no_nl hb.body_no_nl h13
  exact ⟨hMsgId, hFrom, hTo, hCc, hSubj, hIat, hBody⟩

/-- **T1 Theorem (`canon_to_order_invariant`):** Reordering `toList` preserves `canonMsg`. -/
theorem canon_to_order_invariant (e : CanonEmail) {to' : List (List Char)}
    (hperm : List.Perm e.toList to') :
    canonMsg { e with toList := to' } = canonMsg e := by
  unfold canonMsg
  rw [sortAddrs_perm_eq hperm]

/-- **T1 Theorem (`canon_cc_order_invariant`):** Reordering `ccList` preserves `canonMsg`. -/
theorem canon_cc_order_invariant (e : CanonEmail) {cc' : List (List Char)}
    (hperm : List.Perm e.ccList cc') :
    canonMsg { e with ccList := cc' } = canonMsg e := by
  unfold canonMsg
  rw [sortAddrs_perm_eq hperm]

/--
Explicit hash-collision witness predicate for ANY hash function `hash : List Char → Digest`
(including finite-output cryptographic hashes like SHA-256).
-/
def IsCollision {Digest : Type} (hash : List Char → Digest) (x y : List Char) : Prop :=
  x ≠ y ∧ hash x = hash y

/--
**T2 Theorem (`msg_binding` — witness-producing collision reduction):**
For ANY hash function `hash` (no global injectivity assumption on finite hashes),
if two validated emails yield the same `msg` digest `hash (canonMsg a) = hash (canonMsg b)`,
then either every bound canonical field is equal OR `(canonMsg a, canonMsg b)` is an explicit
`IsCollision` witness for `hash`.
-/
theorem msg_binding {Digest : Type} (hash : List Char → Digest)
    {a b : CanonEmail} (ha : ValidCanonEmail a) (hb : ValidCanonEmail b)
    (hHash : hash (canonMsg a) = hash (canonMsg b)) :
    (a.mmMsgId = b.mmMsgId ∧
     a.fromAddr = b.fromAddr ∧
     sortAddrs a.toList = sortAddrs b.toList ∧
     sortAddrs a.ccList = sortAddrs b.ccList ∧
     a.subject = b.subject ∧
     a.iat = b.iat ∧
     a.bodyHex = b.bodyHex) ∨
    IsCollision hash (canonMsg a) (canonMsg b) := by
  by_cases hEq : canonMsg a = canonMsg b
  · exact Or.inl (canon_fields_injective ha hb hEq)
  · exact Or.inr ⟨hEq, hHash⟩

end MultiMailV2
