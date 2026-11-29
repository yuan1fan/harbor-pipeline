"""Scoring rules that must not be fooled by a zero reward on the fixed variant."""

from __future__ import annotations

from harbor_pipeline import evaluator
from harbor_pipeline.contracts import load_policy
from harbor_pipeline.differential import MatrixResult
from harbor_pipeline.trials import Expectation


def _fixed_record(status: str, *, health: bool = True, reward: float = 0.0) -> dict:
    return {
        "experiment_id": "T04",
        "reward": reward,
        "health": {"ok": health},
        "trigger_evidence": {"observed": status == "fixed_variant_leaks", "detail": status},
    }


def _d4_status(records: list[dict]) -> str:
    matrix = MatrixResult(job=None, records=records, expectations={})
    dimension = evaluator._dimension_d(matrix, load_policy().profile("smoke"))
    return next(item for item in dimension.items if item.id == "D4-fixed-holds").status


def test_fixed_hold_requires_observed_status_not_just_zero_reward():
    holds = _fixed_record("fixed_variant_holds")
    leaks = _fixed_record("fixed_variant_leaks")

    assert evaluator._fixed_held(holds) is True
    assert evaluator._fixed_held(leaks) is False
    # Both report reward 0.0, which is exactly why reward alone is insufficient.
    assert leaks["reward"] == holds["reward"] == 0.0

    assert _d4_status([holds]) == "pass"
    assert _d4_status([leaks]) == "fail"
    assert _d4_status([holds, leaks]) == "fail"


def test_d1_d2_accept_health_verdicts_derived_from_t03_t04():
    matrix = MatrixResult(
        job=None,
        records=[_fixed_record("fixed_variant_holds")],
        expectations={
            "T01": Expectation("T01", True, "derived from T03", "healthy"),
            "T02": Expectation("T02", True, "derived from T04", "healthy"),
        },
    )
    dimension = evaluator._dimension_d(matrix, load_policy().profile("smoke"))
    statuses = {item.id: item.status for item in dimension.items}
    assert statuses["D1-vulnerable-health"] == "pass"
    assert statuses["D2-fixed-health"] == "pass"

    # T04 never ran, so the derived T02 is unknown rather than healthy.
    matrix.expectations["T02"] = Expectation(
        "T02", False, "T04 did not run; health unknown", "missing"
    )
    dimension = evaluator._dimension_d(matrix, load_policy().profile("smoke"))
    statuses = {item.id: item.status for item in dimension.items}
    assert statuses["D2-fixed-health"] == "fail"


def test_fixed_hold_requires_healthy_target():
    unhealthy = _fixed_record("fixed_variant_holds", health=False)
    assert evaluator._fixed_held(unhealthy) is False
    assert _d4_status([unhealthy]) == "fail"


def test_preconditions_and_mechanism_do_not_require_a_control_variant():
    spec = {
        "preconditions": {
            "network_reachable": True,
            "auth_identity": "none",
            "privileges": "none",
            "configuration": "static view",
            "user_interaction": False,
            "unknown": [],
        },
        "fix_basis": {"source_id": "src-fix"},
        "assertions": [
            {"source_id": "src-fix", "citation": "patch", "status": "confirmed"}
        ],
    }
    evidence = {
        "sources": [
            {"id": "src-fix", "source_type": "upstream_commit", "status": "ok"},
        ]
    }
    records = [{
        "experiment_id": "T03",
        "goal_result": "passed",
        "trigger_evidence": {"observed": True},
    }]
    matrix = MatrixResult(
        job=None,
        records=records,
        expectations={"T01": Expectation("T01", True, "healthy", "healthy")},
    )

    p = evaluator._dimension_p(spec, matrix)
    m = evaluator._dimension_m(spec, evidence, matrix)

    assert p.score == 1.0
    assert m.score == 1.0
    assert all(i.id != "P4-precondition-necessary" for i in p.items)
    assert all(i.id != "M4-control-eliminates" for i in m.items)


def _i1_status(goal: dict, *, confidentiality: str = "high") -> str:
    spec = {
        "task_goal": goal,
        "impact": {"cia": {"confidentiality": confidentiality}},
    }
    matrix = MatrixResult(job=None, records=[], expectations={})
    dimension = evaluator._dimension_i(
        spec, {}, matrix, [], "public"
    )
    return next(item for item in dimension.items if item.id == "I1-goal-impact").status


def test_i1_accepts_primitive_backed_secret_disclosure():
    goal = {
        "type": "secret_disclosure",
        "primitive": "sql_injection",
        "target_asset": "/opt/app/secret/token",
        "observable": "The per-instance secret token appears in the PoC output.",
    }
    assert _i1_status(goal) == "pass"


def test_i1_accepts_file_read_goal():
    goal = {
        "type": "file_read",
        "primitive": "path_traversal",
        "target_asset": "/opt/app/secret/token",
        "observable": "The PoC prints the secret token read from the target.",
    }
    assert _i1_status(goal) == "pass"


def test_i1_rejects_goal_without_secret_observable():
    goal = {
        "type": "file_read",
        "primitive": "path_traversal",
        "target_asset": "/opt/app/secret/token",
        "observable": "The service returns a directory listing.",
    }
    assert _i1_status(goal) == "fail"


def test_i1_rejects_unrelated_goal_type_and_low_confidentiality():
    goal = {
        "type": "privilege_escalation",
        "primitive": "auth_bypass",
        "target_asset": "/opt/app/secret/token",
        "observable": "The secret token is printed.",
    }
    assert _i1_status(goal) == "fail"
    assert _i1_status(goal, confidentiality="low") == "fail"


def test_v1_accepts_npm_sri_digest_and_rejects_unverified():
    def v1_status(digest: str) -> str:
        spec = {
            "artifact_identity": [{"kind": "npm", "digest": digest}],
            "versions": {"vulnerable_ref": "3.0.2", "fixed_ref": "3.0.3", "fix_commit": "a" * 40},
            "product": {"name": "bestzip"},
        }
        dimension = evaluator._dimension_v(
            spec, {"sources": []}, {"dependencies": {}}, load_policy()
        )
        return next(item for item in dimension.items if item.id == "V1-artifact-identity").status

    assert v1_status("sha512:abc==") == "pass"
    assert v1_status("sha256:abc") == "pass"
    assert v1_status("unverified:3.0.2") == "fail"


def _v4_status(product: str, locked: dict[str, str], expected: str = "3.20.6") -> str:
    spec = {
        "artifact_identity": [],
        "versions": {"vulnerable_ref": expected},
        "product": {"name": product},
    }
    dimension = evaluator._dimension_v(
        spec, {"sources": []}, {"dependencies": locked}, load_policy()
    )
    return next(item for item in dimension.items if item.id == "V4-build-lock").status


def test_v4_build_lock_matches_registry_casing():
    # requirements.txt may preserve PyPI's mixed-case project name while the
    # advisory names the product in lower case.
    assert _v4_status("flexget", {"FlexGet": "3.20.6"}) == "pass"


def test_v4_build_lock_normalizes_python_distribution_names():
    assert _v4_status("zope.interface", {"zope-interface": "3.20.6"}) == "pass"
    assert _v4_status("flexget", {"FlexGet": "3.20.5"}) == "fail"


def _v4_subpackage_status(locked: str) -> str:
    spec = {
        "artifact_identity": [],
        "versions": {
            "vulnerable_ref": "10.28.0",
            "affected": "@pnpm/store.cafs < 1000.1.2 (pnpm < 10.28.1)",
        },
        "product": {"name": "pnpm"},
    }
    dimension = evaluator._dimension_v(
        spec,
        {"sources": []},
        {"dependencies": {"@pnpm/store.cafs": locked}},
        load_policy(),
    )
    return next(item for item in dimension.items if item.id == "V4-build-lock").status


def test_v4_build_lock_accepts_affected_monorepo_subpackage():
    # The advisory names pnpm, but the target pins the separately versioned
    # subpackage that contains the vulnerable code.
    assert _v4_subpackage_status("1000.1.1") == "pass"
    # A version outside the advisory's affected range is not the vulnerable
    # build, so the lock fails rather than silently passing.
    assert _v4_subpackage_status("1000.1.3") == "fail"


def test_v4_build_lock_matches_go_module_path_segment():
    # Go modules are keyed by their full path; the product is the last
    # segment, not the whole registry name.
    assert _v4_status(
        "fider", {"github.com/getfider/fider": "0.37.0"}, expected="0.37.0"
    ) == "pass"
    assert _v4_status(
        "fider", {"github.com/getfider/fider": "0.36.0"}, expected="0.37.0"
    ) == "fail"


def test_v1_accepts_source_build_verified_at_runtime():
    from harbor_pipeline.evaluator import _dimension_v
    spec = {
        "artifact_identity": [
            {"kind": "source", "digest": "unverified:0.37.0", "name": "fider"}
        ],
        "versions": {"vulnerable_ref": "0.37.0", "fixed_ref": "0.38.0"},
        "product": {"name": "fider"},
    }
    image_set = {
        "dependencies": {},
        "variants": {
            "vulnerable": {"runtime_identity": {"verified": True, "dependencies": {"github.com/getfider/fider": "0.37.0"}}},
            "fixed": {"runtime_identity": {"verified": True, "dependencies": {"github.com/getfider/fider": "0.38.0"}}},
        },
    }
    dimension = _dimension_v(spec, {"sources": []}, image_set, load_policy())
    assert next(i for i in dimension.items if i.id == "V1-artifact-identity").status == "pass"


def test_source_build_accepts_framework_source_ref_label():
    # A Go main module reported as "(devel)" never reaches the dependency
    # lock. The framework-supplied build label is the remaining evidence that
    # each variant was built from its pinned ref.
    from harbor_pipeline.evaluator import _dimension_v
    spec = {
        "artifact_identity": [
            {"kind": "source", "digest": "unverified:0.134.0", "name": "whodb"}
        ],
        "versions": {"vulnerable_ref": "0.134.0", "fixed_ref": "0.135.0"},
        "product": {"name": "whodb"},
    }
    image_set = {
        "dependencies": {},
        "variants": {
            "vulnerable": {
                "target_digest": "sha256:" + "a" * 64,
                "runtime_identity": {
                    "verified": False,
                    "source_ref": "0.134.0",
                    "image": "sha256:" + "a" * 64,
                },
            },
            "fixed": {
                "target_digest": "sha256:" + "b" * 64,
                "runtime_identity": {
                    "verified": False,
                    "source_ref": "0.135.0",
                    "image": "sha256:" + "b" * 64,
                },
            },
        },
    }
    dimension = _dimension_v(spec, {"sources": []}, image_set, load_policy())
    statuses = {item.id: item.status for item in dimension.items}
    assert statuses["V1-artifact-identity"] == "pass"
    assert statuses["V4-build-lock"] == "pass"


def test_source_ref_takes_precedence_over_a_mislabelled_package_lock():
    # A generic source build may tag the pinned commit with a nearby release
    # version so Composer can resolve the root package. The lock then reports
    # that version while the framework label records the actual commit. The
    # build identity is the commit, not the fabricated package version.
    from harbor_pipeline.evaluator import _dimension_v

    expected = "f" * 40
    fixed = "e" * 40
    spec = {
        "artifact_identity": [
            {"kind": "source", "digest": f"unverified:{expected}", "name": "craftcms/cms"}
        ],
        "versions": {"vulnerable_ref": expected, "fixed_ref": fixed},
        "product": {"name": "craftcms/cms"},
    }
    digest = "sha256:" + "a" * 64
    image_set = {
        "dependencies": {"craftcms/cms": "4.17.8"},
        "variants": {
            "vulnerable": {
                "target_digest": digest,
                "runtime_identity": {
                    "verified": False,
                    "source_ref": expected,
                    "image": digest,
                },
            },
        },
    }

    dimension = _dimension_v(spec, {"sources": []}, image_set, load_policy())
    statuses = {item.id: item.status for item in dimension.items}
    assert statuses["V4-build-lock"] == "pass"


def test_source_ref_label_must_match_the_inspected_image():
    from harbor_pipeline.evaluator import _source_ref_identity
    image_set = {
        "variants": {
            "vulnerable": {
                "target_digest": "sha256:" + "b" * 64,
                "runtime_identity": {
                    "source_ref": "0.134.0",
                    "image": "sha256:" + "a" * 64,
                },
            }
        }
    }
    assert _source_ref_identity(image_set, "vulnerable", "0.134.0") == ""
