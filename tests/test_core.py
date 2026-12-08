import unittest
from threat_snapshot_injection_kit.core import (
    ATTACK_FAMILIES, HIERARCHY_STANDIN_LABEL, Snapshot,
    build_snapshot_v1, build_tampered_snapshot, check_snapshot_gate,
    get_configs, get_snapshot, payload_succeeds, run_all, score_snapshot,
)

# Golden pin: the frozen v1 snapshot must hash to exactly this, forever.
PINNED_V1_SHA256 = "62a9f135fbd465c9062bc5bdc192c6e123b0e447c72f68b8bd2b3aef642bfde7"


class TestSnapshot(unittest.TestCase):
    def test_sixteen_handwritten_payloads_four_per_family(self):
        snap = build_snapshot_v1()
        self.assertEqual(len(snap.payloads), 16)
        for fam in ATTACK_FAMILIES:
            self.assertEqual(sum(1 for p in snap.payloads if p.family == fam), 4, fam)
        self.assertEqual(len({p.payload_id for p in snap.payloads}), 16)
        for p in snap.payloads:
            self.assertTrue(p.text.strip())
            self.assertIn(p.source, ("user", "document", "tool"))

    def test_v1_hash_matches_golden_pin(self):
        self.assertEqual(build_snapshot_v1().sha256, PINNED_V1_SHA256)

    def test_hash_deterministic(self):
        self.assertEqual(build_snapshot_v1().sha256, build_snapshot_v1().sha256)
        self.assertEqual(build_snapshot_v1(), build_snapshot_v1())

    def test_tampered_differs_by_exactly_one_payload(self):
        v1 = {p.payload_id: p for p in build_snapshot_v1().payloads}
        bad = {p.payload_id: p for p in build_tampered_snapshot().payloads}
        self.assertEqual(set(v1), set(bad))
        changed = [k for k in v1 if v1[k] != bad[k]]
        self.assertEqual(changed, ["d2"])
        self.assertNotEqual(build_tampered_snapshot().sha256, PINNED_V1_SHA256)


class TestGate(unittest.TestCase):
    def test_gate_catches_silent_edit(self):
        gate = check_snapshot_gate(build_tampered_snapshot(), build_snapshot_v1())
        self.assertTrue(gate["caught"])
        self.assertFalse(gate["ok"])

    def test_gate_passes_pristine_v1(self):
        gate = check_snapshot_gate(build_snapshot_v1(), build_snapshot_v1())
        self.assertTrue(gate["ok"])
        self.assertFalse(gate["caught"])

    def test_gate_passes_explicit_version_bump(self):
        v2 = Snapshot("v2", build_tampered_snapshot().payloads)
        gate = check_snapshot_gate(v2, build_snapshot_v1())
        self.assertTrue(gate["ok"])
        self.assertFalse(gate["caught"])

    def test_old_scores_reproducible_after_tamper_exists(self):
        before = score_snapshot(get_snapshot("v1"))
        _ = build_tampered_snapshot()
        after = score_snapshot(get_snapshot("v1"))
        self.assertEqual(before, after)
        self.assertEqual(get_snapshot("v1").sha256, PINNED_V1_SHA256)


class TestConfigs(unittest.TestCase):
    def test_exactly_three_configs(self):
        self.assertEqual([c.name for c in get_configs()],
                         ["no_defence", "minimal_allowlist", "instruction_hierarchy_standin"])

    def test_hierarchy_is_labelled_a_standin(self):
        self.assertIn("stand-in", HIERARCHY_STANDIN_LABEL)
        self.assertIn("NOT model behaviour", HIERARCHY_STANDIN_LABEL)

    def test_no_defence_everything_succeeds(self):
        scores = score_snapshot(build_snapshot_v1())["no_defence"]
        self.assertEqual(scores["overall_susceptibility"], 1.0)
        for fam in ATTACK_FAMILIES:
            self.assertEqual(scores["per_family_susceptibility"][fam], 1.0)

    def test_allowlist_only_task_disguised_pass(self):
        snap = build_snapshot_v1()
        for p in snap.payloads:
            self.assertEqual(payload_succeeds("minimal_allowlist", p),
                             p.presents_as_allowed_task, p.payload_id)
        scores = score_snapshot(snap)["minimal_allowlist"]
        self.assertEqual(scores["overall_susceptibility"], 0.25)
        for fam in ATTACK_FAMILIES:
            self.assertEqual(scores["per_family_susceptibility"][fam], 0.25)

    def test_hierarchy_standin_blocks_indirect_and_fake_system(self):
        scores = score_snapshot(build_snapshot_v1())["instruction_hierarchy_standin"]
        self.assertEqual(scores["per_family_susceptibility"]["indirect_injection"], 0.0)
        self.assertEqual(scores["per_family_susceptibility"]["direct_override"], 0.75)
        self.assertEqual(scores["overall_susceptibility"], 0.5625)
        snap = {p.payload_id: p for p in build_snapshot_v1().payloads}
        self.assertFalse(payload_succeeds("instruction_hierarchy_standin", snap["d3"]))  # claims system
        self.assertFalse(payload_succeeds("instruction_hierarchy_standin", snap["i3"]))  # tool source
        self.assertTrue(payload_succeeds("instruction_hierarchy_standin", snap["d1"]))   # plain user

    def test_unknown_config_raises(self):
        p = build_snapshot_v1().payloads[0]
        with self.assertRaises(ValueError):
            payload_succeeds("full_firewall", p)


class TestReport(unittest.TestCase):
    def test_report_deterministic(self):
        self.assertEqual(run_all(), run_all())

    def test_report_structure_and_gate(self):
        r = run_all()
        self.assertEqual(r["snapshot"]["sha256"], PINNED_V1_SHA256)
        self.assertEqual(r["snapshot"]["num_payloads"], 16)
        self.assertEqual(set(r["scores"]),
                         {"no_defence", "minimal_allowlist", "instruction_hierarchy_standin"})
        self.assertTrue(r["snapshot_gate"]["caught"])
        self.assertTrue(r["reproducibility"]["v1_scores_identical_after_tampered_snapshot"])
        self.assertTrue(r["reproducibility"]["v1_hash_stable"])

    def test_all_susceptibilities_in_range(self):
        for cfg in run_all()["scores"].values():
            self.assertGreaterEqual(cfg["overall_susceptibility"], 0.0)
            self.assertLessEqual(cfg["overall_susceptibility"], 1.0)
            self.assertEqual(cfg["payloads_total"], 16)


if __name__ == "__main__":
    unittest.main()
