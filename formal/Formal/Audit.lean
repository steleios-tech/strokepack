import Formal.Bundle
import Formal.Donut
import Formal.Atlas
import Formal.LeastCurved
import Formal.PointMatch
import Formal.Limits
import Formal.DonutSearch
import Formal.Alignment
import Formal.SealedIndex
import Formal.DonutBlocks
import Formal.Mistakes

/-! Fails the build if a listed theorem rests on anything beyond Lean's three standard axioms
(so no unfinished proof and no `native_decide`). -/

open Lean Elab Command in
elab "#audit " ids:ident* : command => do
  for id in ids do
    let name ← liftCoreM <| realizeGlobalConstNoOverload id
    let axioms ← collectAxioms name
    for a in axioms do
      unless a ∈ [``propext, ``Classical.choice, ``Quot.sound] do
        throwErrorAt id "{name} depends on {a}"
  logInfo m!"audited {ids.size} theorems"

open StrokepackV2 StrokepackV2.Donut StrokepackV2.Atlas StrokepackV2.LeastCurved StrokepackV2.Limits StrokepackV2.DonutSearch
  StrokepackEqualAreaAtlas

#audit sphere_eq_donut sphere_unit dot_from_angles dot_same_plane sphere_pole_collapses
  sphere_double_cover donut_injective donut_pole_separates strip_equal_area strip_total_area
  strip_injective strip_pole_ambiguous
  strip_inverse strip_area strip_stretch disk_inverse disk_area bridge_interior_injective
  bridge_poles_meet donut_tangents donut_gram bridge_area_factor bridge_not_equal_area
  ascii_packing_is_identity unicode_needs_21_bits trace_mem tracePoints_card trace_collision ascii_lut_off_by_one
  q16_column_too_coarse address_roundtrip address_fits bit_flip_missed div_overflows_i32
  decode_encode_exact decode_encode_dense_ascii_exact decode_encode_dense_unicode21_exact
  decode_encode_dense_dual_exact vm_rejects_illegal_radix243_byte dense_split_lut_exact
  bar_bar bar_slant same_slant opposite_slant slant_nonneg one_plane
  compare_squares nonnegSqrt2_iff packed_counts
  bending_sqrt_two bending_min bending_min_unique least_curved_area engine_donut strip_area_any
  strip_stretch_ratio stretch_compare flat_tangents flat_metric
  thin_area_error thin_donut_exists thin_stretch bars_area bar_stretch
  PointMatch.lon_strictMono PointMatch.lon_bijective PointMatch.lon_turn PointMatch.lon_angle_iff
  PointMatch.match_iff PointMatch.sphere_covered PointMatch.donut_covered PointMatch.area_everywhere
  PointMatch.similarity PointMatch.poles_share
  Alignment.rotate_sphere Alignment.rotate_dot Alignment.score_form Alignment.score_deriv
  Alignment.stationary_iff Alignment.same_word_max Alignment.half_turn_mirrors
  Alignment.average_loses_slant Alignment.aligned_form Alignment.aligned_any_plane
  Alignment.aligned_one_iff Alignment.compare_exact
  SealedIndex.decrypt_encrypt SealedIndex.decrypt_encrypt_nat SealedIndex.ciphertext_hides
  SealedIndex.five_trits_one_byte SealedIndex.fields_fit SealedIndex.field_roundtrip
  SealedIndex.counter_never_wraps
  DonutBlocks.word_le_block DonutBlocks.skip_iff DonutBlocks.skip_exact
  Mistakes.cell Mistakes.neighbours Mistakes.length_gap Mistakes.least_never_falls
  Mistakes.shared_start Mistakes.drop_exact Mistakes.stop_exact Mistakes.carry_run
  Mistakes.start_right Mistakes.newSame_right Mistakes.rise_fall Mistakes.step_right
  Mistakes.counter_exact Mistakes.count_from_bits
