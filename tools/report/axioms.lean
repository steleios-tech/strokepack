/-
  The axioms behind the main theorems, for the test report. Every theorem
  must depend only on Lean's standard axioms (propext, Classical.choice,
  Quot.sound): no `sorryAx`, no added axiom.
-/
import Formal

#print axioms Formal.FleetScenario.full_offer_serves_everyone
#print axioms Formal.FleetScenario.pq_device_takes_only_its_own
#print axioms Formal.FleetScenario.pure_device_takes_only_pure
#print axioms Formal.FleetScenario.floor_respected
#print axioms Formal.FleetScenario.uncovered_takes_nothing
#print axioms Formal.FleetScenario.replay_refused
#print axioms Formal.Trust.thief_cannot_rotate
#print axioms Formal.Trust.update_version_mono
#print axioms Formal.Device.trust_version_mono
#print axioms Formal.Device.trust_gap_refused
#print axioms Formal.Merkle.verify_complete
#print axioms Formal.Pack.decode_inj
#print axioms Formal.encode_injective
#print axioms Formal.Schemes.packScheme_needs_signed
#print axioms Formal.Hashes.digestBytes_injective
#print axioms Formal.Slots.commit_some
#print axioms StrokepackV2.Alignment.aligned_one_iff
#print axioms StrokepackV2.Alignment.compare_exact
#print axioms StrokepackV2.SealedIndex.decrypt_encrypt
#print axioms StrokepackV2.DonutBlocks.skip_exact
#print axioms StrokepackV2.Mistakes.counter_exact
#print axioms StrokepackV2.Mistakes.drop_exact
#print axioms StrokepackV2.Mistakes.stop_exact
