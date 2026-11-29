"""Admission must fail on incomplete execution or unsupported provenance."""

from harbor_pipeline import fixtures
from harbor_pipeline.contracts import load_policy
from harbor_pipeline.differential import MatrixResult
from harbor_pipeline.evaluator import evaluate
from harbor_pipeline.trials import Expectation


def candidate():
    spec = fixtures.cve_spec()
    evidence = fixtures.evidence_index()
    sources = {source["id"]: source for source in evidence["sources"]}
    for assertion in spec["assertions"]:
        assertion["evidence_quote"] = assertion["text"]
        assertion["evidence_sha256"] = sources[assertion["source_id"]]["content_sha256"]
    spec["business_probes"] = [{"path": "/static/hello.txt", "status": 200, "contains": "hello"}]
    image = "sha256:" + "a" * 64
    images = {"target_digest": image, "dependencies": {"example-webapp": "1.2.3"}, "variants": {}}
    for variant, version, identity in (("vulnerable", "1.2.3", image), ("fixed", "1.2.4", "sha256:" + "b" * 64)):
        images["variants"][variant] = {
            "target_digest": identity,
            "runtime_identity": {"verified": True, "image": identity, "dependencies": {"example-webapp": version}},
        }
    matrix = MatrixResult(matrix_repeats=3)
    for experiment_id in ("T01", "T02", "T03", "T04", "T05", "T06", "T07", "T10", "T12"):
        matrix.expectations[experiment_id] = Expectation(experiment_id, True, "observed", "healthy")
    for experiment_id, variant, status, count in (
        ("T03", "vulnerable", "goal_passed", 3), ("T04", "fixed", "fixed_variant_holds", 3),
        ("T05", "vulnerable", "artifact_missing", 1), ("T06", "vulnerable", "goal_failed", 1),
        ("T07", "vulnerable", "goal_failed", 1), ("T10", "vulnerable", "goal_failed", 1),
        ("T09", "vulnerable", "goal_passed", 3), ("T09", "fixed", "fixed_variant_holds", 3),
    ):
        for index in range(count):
            success = status == "goal_passed"
            record = fixtures.trial_record(experiment_id, variant, "passed" if success else "failed", observed=success)
            record.update(artifact_digest=image, seed=index)
            record["trigger_evidence"]["detail"] = status
            if experiment_id == "T09":
                record["_audit"] = {"mode": "clean-rebuild", "actual_image_digest": image, "no_cache": True}
            matrix.records.append(record)
    return dict(spec=spec, evidence=evidence, matrix=matrix, image_set=images,
                policy=load_policy(), profile_name="qualification", cold_rebuild=True)


def test_complete_execution_evidence_is_admitted():
    result = evaluate(**candidate())
    assert result.admitted, result.evaluation["failure_reasons"]


def test_admission_uses_the_minimal_t_gate_set():
    result = evaluate(**candidate())
    ids = {gate["id"] for gate in result.hard_conditions}
    assert {"T01", "T03", "T13-build-identity", "T20-sampling"} <= ids
    # The old V/P/M/D aliases remain diagnostic items in `dimensions`, but
    # they must not be separate admission gates.
    legacy = {
        "T01-vulnerable-health", "T02-fixed-health", "T03-vulnerable-poc",
        "T04-fixed-holds", "V1-artifact-identity", "V2-version-pair",
        "V3-sources-local", "V4-build-lock", "P1-preconditions",
        "P2-auth-precondition", "P3-target-reachable", "M1-fix-source",
        "M2-root-cause-cited", "M3-trigger-observed", "D1-vulnerable-health",
        "D2-fixed-health", "D3-poc-successes", "D4-fixed-holds",
        "I1-goal-impact", "I2-policy-clean", "I5-network-policy",
        "t01_vulnerable_health", "t02_fixed_health",
        "reference_poc_all_success", "zero_fixed_success",
        "runtime_identity_vulnerable", "runtime_identity_fixed",
        "artifact_digest", "paired_samples", "min_valid_trials",
    }
    assert not legacy & ids


def test_partial_pair_matrix_is_rejected():
    kwargs = candidate()
    records = kwargs["matrix"].records
    records.remove(next(record for record in records if record["experiment_id"] == "T04"))
    result = evaluate(**kwargs)
    assert not result.admitted
    assert any("T20-sampling" in reason for reason in result.evaluation["failure_reasons"])


def test_reusing_prebuilt_images_does_not_count_as_clean_rebuilds():
    kwargs = candidate()
    for record in kwargs["matrix"].records:
        if record["experiment_id"] == "T09":
            record["_audit"] = {"mode": "prebuilt-replay"}
    assert not evaluate(**kwargs).admitted


def test_default_admission_needs_no_cold_rebuild_evidence():
    kwargs = candidate()
    kwargs.pop("cold_rebuild")
    kwargs["matrix"].records = [r for r in kwargs["matrix"].records if r["experiment_id"] != "T09"]
    result = evaluate(**kwargs)
    assert result.admitted, result.evaluation["failure_reasons"]
    assert result.evaluation["quality_flags"]["cold_rebuild"] == "disabled"
    assert not any(g["id"].startswith("clean_rebuild_") or g["id"] == "seed_stability"
                   for g in result.hard_conditions)

    kwargs["cold_rebuild"] = True
    result = evaluate(**kwargs)
    assert not result.admitted
    assert result.evaluation["quality_flags"]["cold_rebuild"] == "fail"
    assert {g["id"] for g in result.hard_conditions if not g["passed"]} == {
        "clean_rebuild_vulnerable", "clean_rebuild_fixed",
    }


def test_cold_rebuild_opt_in_requires_all_rounds_and_no_errors():
    kwargs = candidate()
    result = evaluate(**kwargs)
    assert result.admitted
    assert result.evaluation["quality_flags"]["cold_rebuild"] == "pass"
    kwargs["matrix"].records.pop()  # Missing the third fixed round.
    result = evaluate(**kwargs)
    assert not result.admitted
    assert {g["id"] for g in result.hard_conditions if not g["passed"]} == {"clean_rebuild_fixed"}

    kwargs = candidate()
    kwargs["extra_seed_errors"] = ["cold build failed"]
    result = evaluate(**kwargs)
    assert not result.admitted
    assert not next(g for g in result.hard_conditions if g["id"] == "seed_stability")["passed"]


def test_metadata_from_a_different_image_does_not_attest_the_target():
    kwargs = candidate()
    kwargs["image_set"]["variants"]["fixed"]["runtime_identity"]["image"] = "unrelated-image"
    assert not evaluate(**kwargs).admitted


def test_framework_negatives_cannot_replace_candidate_negatives():
    kwargs = candidate()
    for record in kwargs["matrix"].records:
        if record["experiment_id"] == "T07":
            record["_audit"] = {"mode": "framework-verifier"}
    assert not evaluate(**kwargs).admitted


def test_legacy_assertions_without_source_excerpts_do_not_get_grandfathered():
    kwargs = candidate()
    for assertion in kwargs["spec"]["assertions"]:
        assertion.pop("evidence_quote")
        assertion.pop("evidence_sha256")
    assert not evaluate(**kwargs).admitted
