import LeafCounterProofs.NonVacuity

-- Each line must name only `propext`, `Classical.choice` and `Quot.sound`, or fewer. A `sorry`
-- anywhere under a theorem shows up here as `sorryAx`. `check.sh` fails if a theorem in
-- `Headline.lean` or `NonVacuity.lean` is missing here.
#print axioms LeafCounterProofs.no_leaf_signed_twice
#print axioms LeafCounterProofs.next_leaf_is_new
#print axioms LeafCounterProofs.one_machine_enabled
#print axioms LeafCounterProofs.signed_leaves_are_on_disk
#print axioms LeafCounterProofs.stale_export_refused
#print axioms LeafCounterProofs.export_is_a_floor
#print axioms LeafCounterProofs.export_is_past_the_import_floor
#print axioms LeafCounterProofs.disabled_key_never_signs
#print axioms LeafCounterProofs.every_leaf_is_in_the_key
#print axioms LeafCounterProofs.out_of_leaves_iff
#print axioms LeafCounterProofs.new_key_starts
#print axioms LeafCounterProofs.can_sign
#print axioms LeafCounterProofs.can_register
#print axioms LeafCounterProofs.can_disable
#print axioms LeafCounterProofs.can_raise
#print axioms LeafCounterProofs.set_self
#print axioms LeafCounterProofs.a_key_moves_and_comes_back
