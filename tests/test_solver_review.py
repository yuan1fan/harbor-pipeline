"""White-box presentation and the solver fairness review."""

from __future__ import annotations

import json

import pytest

from harbor_pipeline import authoring, solver_review
from harbor_pipeline.config import Config, ModelSettings
from harbor_pipeline.errors import TaskError
from harbor_pipeline.generator import render_task
from harbor_pipeline.pipeline import CvePipeline
from harbor_pipeline.providers.base import ModelResponse
from harbor_pipeline.synthesis import Synthesis
from harbor_pipeline.util import digest, write_json

from test_auto_synthesis import CVE, _bundle
from test_authoring import _spec
from test_goal_families import _synthesis as simple_synthesis
from test_pipeline_authoring import _pipeline


def _config() -> Config:
    return Config(
        models={
            "default": ModelSettings(),
            "reviewer": ModelSettings(
                provider="claude-cli", model="reviewer-model", max_output_tokens=8000
            ),
            "solver": ModelSettings(provider="claude-code", model="solver-model"),
        }
    )


def _white_box() -> Synthesis:
    body = _bundle()
    body["task_goal"]["family"] = "secret_read"
    body["preconditions"]["auth_scheme"] = "none"
    body["presentation"] = {
        "mode": "white_box",
        "reason": "The route is behind an undocumented internal config file.",
        "hints": ["The static root is configured in app.py."],
        "source_paths": ["app.py"],
    }
    return Synthesis(
        cve_id=CVE,
        bundle=body,
        model_identity="test",
        usage={},
        prompt_sha256="",
        generated_at="2026-01-01T00:00:00+00:00",
        digest=digest(body),
    )


def test_white_box_renders_source_mount_and_context():
    task = render_task(
        _spec(),
        scenario_name="synthesized",
        variant="vulnerable",
        synthesis=_white_box(),
    )
    compose = task.files["environment/docker-compose.yaml"]
    assert "./source:/workspace/source:ro" in compose
    assert "environment/source/app.py" in task.files
    assert "environment/source/entrypoint.sh" not in task.files
    instruction = task.files["instruction.md"]
    assert "white box" in instruction.lower()
    assert "/workspace/source" in instruction
    assert "The static root is configured in app.py." in instruction
    assert 'presentation_mode = "white_box"' in task.files["task.toml"]


def test_black_box_does_not_mount_source():
    task = render_task(
        _spec(),
        scenario_name="synthesized",
        variant="vulnerable",
        synthesis=simple_synthesis("secret_read"),
    )
    assert "/workspace/source" not in task.files["environment/docker-compose.yaml"]
    assert 'presentation_mode = "black_box"' in task.files["task.toml"]


class _FakeProvider:
    name = "fake"

    def __init__(self, review: dict):
        self.review = review
        self.requests: list = []

    def generate(self, request):
        self.requests.append(request)
        return ModelResponse(
            text=json.dumps(self.review),
            structured=self.review,
            usage={"input_tokens": 1, "output_tokens": 1},
            model_identity="fake",
        )

    def health(self):
        return {"ok": True}


def test_review_prompt_includes_solution_and_solver_result(monkeypatch):
    review = {
        "solved": False,
        "fair": False,
        "guess_work": 5,
        "recommended_mode": "white_box",
        "missing_context": ["the static root is configured elsewhere"],
        "score": 2,
        "verdict": "revise",
        "recommendations": ["switch to white_box", "name app.py in hints"],
        "reason": "The solver had no way to discover the internal config.",
        "fidelity": "supported",
        "fidelity_reason": "The supplied patch and source support the original mechanism.",
    }
    provider = _FakeProvider(review)
    monkeypatch.setattr(solver_review, "build_provider", lambda config, role: provider)
    task = render_task(
        _spec(),
        scenario_name="synthesized",
        variant="vulnerable",
        synthesis=_white_box(),
    )
    solver = {
        "attempts": 1,
        "successes": 0,
        "success_rate": 0.0,
        "failure_types": {"goal_failed": 1},
        "trials": [
            {
                "success": False,
                "failure_type": "goal_failed",
                "duration_sec": 120.0,
                "reward": 0.0,
                "usage": {"n_input_tokens": 10, "n_output_tokens": 5},
            }
        ],
    }
    result = solver_review.review_task(
        task,
        solver,
        _config(),
        presentation={"mode": "white_box"},
    )
    assert result["verdict"] == "revise"
    prompt = provider.requests[0].prompt
    assert "Reference exploit" in prompt
    assert "did NOT see" in prompt
    assert "The static root is configured in app.py." in prompt
    assert "Solver PoC" in prompt
    assert "goal_failed" in prompt


def test_solver_review_prompt_is_presentation_only():
    prompt = authoring.solver_review_prompt("REPORT")
    assert "do not rewrite" in prompt.lower()
    assert "bundle.json.presentation" in prompt
    assert "target/reference/" in prompt
    assert "harbor-author submit" in prompt


def test_solver_review_prompt_allows_review_named_defects():
    prompt = authoring.solver_review_prompt("REPORT")
    assert "instruction, metadata or deployment defect" in prompt
    assert "Do not add an intended route" in prompt
    assert "do not weaken the vulnerable path" in prompt


def test_solver_review_reuses_a_matching_instruction(tmp_path, monkeypatch):
    task = render_task(
        _spec(),
        scenario_name="synthesized",
        variant="vulnerable",
        synthesis=_white_box(),
    )
    config = _config()
    config.pipeline.output_dir = str(tmp_path / "runs")
    pipeline = CvePipeline(
        config=config,
        cve_id=CVE,
        run_id="reuse-review",
        scenario="auto",
        output_root=tmp_path / "runs",
    )
    pipeline.store.create()
    pipeline.store.write_artifact("image-set.json", {})
    pipeline.store.write_artifact("evidence-index.json", {"sources": []})
    pipeline._solver_task = lambda spec, job: (task, tmp_path / "solver-task")
    review = {
        "solved": True, "fair": True, "guess_work": 1,
        "recommended_mode": "white_box", "missing_context": [], "score": 5,
        "verdict": "release", "recommendations": [],
        "reason": "The instruction provides the necessary application context.",
        "fidelity": "supported", "fidelity_reason": "The source and patch support the intended mechanism.",
    }
    monkeypatch.setattr(solver_review, "build_provider", lambda *args: _FakeProvider(review))
    monkeypatch.setattr(solver_review, "run_solver", lambda *args, **kw: {"trials": [], "successes": 1})
    existing = pipeline.solver_review(_spec())
    def boom(*_args, **_kwargs):
        raise AssertionError("solver called")
    monkeypatch.setattr(solver_review, "run_solver", boom)
    assert pipeline.solver_review(_spec()) == existing
    # Identical instructions are insufficient after a source-only change.
    import pytest
    task.files["environment/target/app.py"] += "\n# changed code\n"
    with pytest.raises(AssertionError, match="solver called"):
        pipeline.solver_review(_spec())


def test_solver_review_attaches_provenance(monkeypatch):
    review = {
        "solved": True,
        "fair": True,
        "guess_work": 1,
        "recommended_mode": "black_box",
        "missing_context": [],
        "score": 5,
        "verdict": "release",
        "recommendations": [],
        "reason": "The instruction and the running service were sufficient.",
        "fidelity": "supported",
        "fidelity_reason": "The supplied patch and source support the original mechanism.",
    }
    provider = _FakeProvider(review)
    monkeypatch.setattr(solver_review, "build_provider", lambda config, role: provider)
    task = render_task(
        _spec(),
        scenario_name="synthesized",
        variant="vulnerable",
        synthesis=_white_box(),
    )
    result = solver_review.solver_review(
        task, {"attempts": 1, "successes": 1, "trials": []}, _config(),
        presentation={"mode": "white_box"},
    )
    assert result["review"]["verdict"] == "release"
    assert result["task_digest"] == task.task_digest
    assert result["instruction_sha256"] == digest(task.files["instruction.md"])


def test_native_reviewer_reported_usd_is_charged_to_batch_ledger(tmp_path, monkeypatch):
    from harbor_pipeline.budget import Ledger
    task = render_task(_spec(), scenario_name="synthesized", variant="vulnerable", synthesis=_white_box())
    config = _config()
    pipeline = CvePipeline(config=config, cve_id=CVE, run_id="review-cost", scenario="auto", output_root=tmp_path)
    pipeline.store.create()
    pipeline.store.write_artifact("image-set.json", {})
    pipeline.store.write_artifact("evidence-index.json", {"sources": []})
    monkeypatch.setattr(pipeline, "_solver_task", lambda *_args: (task, tmp_path / "solver-task"))
    ledger = Ledger.load_or_create(tmp_path / "ledger.json", limits={"calls": 2, "tokens": 100_000, "usd": 1.0})
    monkeypatch.setattr(pipeline, "_ledger", lambda: ledger)
    monkeypatch.setattr(solver_review, "run_solver", lambda *a, **kw: {"trials": [], "successes": 1})
    # Actual saved usage from CVE-2026-21894's reviewer checkpoint.
    usage = {"input_tokens": 60493, "output_tokens": 13876, "usd": 0.649365}
    monkeypatch.setattr(solver_review, "solver_review", lambda *a, **kw: {
        "review_protocol": 2, "task_digest": task.task_digest,
        "instruction_sha256": digest(task.files["instruction.md"]), "usage": usage,
        "review": {"verdict": "release", "score": 4, "fidelity": "supported"},
    })
    pipeline.solver_review(_spec())
    used = ledger.snapshot()["used"]
    assert used["usd"] == usage["usd"]
    assert used["tokens"] == 74369
    assert used["calls"] == 1


def test_fixed_submission_failure_blocks_release(tmp_path):
    pipeline = _pipeline(tmp_path)
    review = {
        "review": {
            "verdict": "release",
            "score": 5,
            "fidelity": "supported",
            "reason": "looks fair",
        },
        "solver": {
            "trials": [{"evidence_status": "fixed_submission_failed"}],
        },
    }

    with pytest.raises(TaskError) as caught:
        pipeline._require_review_verdict(review)

    assert caught.value.category.code == "validation_error"
    assert caught.value.detail["revision_scope"] == "unintended_solution"


def test_goal_failure_is_not_an_unintended_solution(tmp_path):
    pipeline = _pipeline(tmp_path)
    review = {
        "review": {
            "verdict": "release",
            "score": 5,
            "fidelity": "supported",
            "reason": "hard but fair",
        },
        "solver": {"trials": [{"evidence_status": "goal_failed"}]},
    }

    pipeline._require_review_verdict(review)


def test_solver_summary_carries_fixed_replay_and_poc(tmp_path):
    trial_dir = tmp_path / "trial"
    poc = trial_dir / "artifacts" / "logs" / "artifacts" / "poc"
    poc.parent.mkdir(parents=True)
    poc.write_text("#!/usr/bin/env python3\nprint('solver path')\n", encoding="utf-8")
    write_json(
        trial_dir / "verifier" / "evidence.json",
        {
            "status": "fixed_submission_failed",
            "submitted_observed": True,
            "fixed_replay": {"status": "fixed_variant_leaks"},
        },
    )
    trial = {
        "success": False,
        "failure_type": "goal_failed",
        "evidence_status": "fixed_submission_failed",
        "reward": 0.0,
        "trial_dir": str(trial_dir),
    }

    summary = solver_review._solver_summary({"trials": [trial]})
    assert "fixed_submission_failed" in summary
    assert "fixed_variant_leaks" in summary
    assert "solver path" in solver_review._solver_poc_excerpt(trial)


def test_unintended_solution_prompt_allows_target_changes():
    prompt = authoring.unintended_solution_prompt("REPORT")
    assert "inputs/solver-poc.py" in prompt
    assert "harbor-author probe --submitted" in prompt
    assert "BOTH vulnerable and fixed" in prompt
    assert "target-fixed/" in prompt
    assert "Do not blacklist" in prompt


def test_replay_retry_needed_is_limited_to_solver_side_failures(tmp_path):
    assert solver_review.replay_retry_needed({"evidence_status": "goal_failed"})
    assert not solver_review.replay_retry_needed({"evidence_status": "artifact_missing"})
    assert not solver_review.replay_retry_needed(
        {"evidence_status": "fixed_submission_failed"}
    )

    trial_dir = tmp_path / "trial"
    write_json(
        trial_dir / "verifier" / "evidence.json",
        {"status": "target_unhealthy", "submitted_observed": True},
    )
    assert solver_review.replay_retry_needed(
        {"evidence_status": "target_unhealthy", "trial_dir": str(trial_dir)}
    )


def test_combine_solver_results_keeps_all_replay_attempts():
    combined = solver_review.combine_solver_results([
        {
            "trials": [{"success": False, "failure_type": "goal_failed"}],
            "usage": {"cost_usd": 1.0},
            "job_name": "first",
        },
        {
            "trials": [{"success": True, "failure_type": None}],
            "usage": {"cost_usd": 2.0},
            "job_name": "second",
        },
    ])
    assert combined["job_name"] == "second"
    assert combined["attempts"] == 2
    assert combined["successes"] == 1
    assert combined["replay_feedback_attempts"] == 1
    assert combined["usage"]["cost_usd"] == 3.0


def test_replay_feedback_carries_replay_contract_and_stderr(tmp_path):
    trial_dir = tmp_path / "trial"
    write_json(
        trial_dir / "verifier" / "evidence.json",
        {
            "status": "goal_failed",
            "submitted_exit": 1,
            "submitted_observed": False,
            "reference_observed": True,
            "submitted_stderr": "connection refused: target:80",
        },
    )
    feedback = solver_review.replay_feedback(
        {"evidence_status": "goal_failed", "trial_dir": str(trial_dir)}, 42
    )
    assert "connection refused: target:80" in feedback
    assert "TARGET_HOST and TARGET_PORT" in feedback
    assert "42 model turns" in feedback


def test_trial_session_file_prefers_native_jsonl(tmp_path):
    import uuid

    session = tmp_path / "trial" / "agent" / "sessions" / "projects" / "-workspace"
    session.mkdir(parents=True)
    path = session / f"{uuid.uuid4()}.jsonl"
    path.write_text("{}\n", encoding="utf-8")
    assert solver_review.trial_session_file(
        {"trial_dir": str(tmp_path / "trial")}
    ) == path


def test_valid_reward_is_not_discarded_by_post_verifier_exception():
    solver_review.require_valid_solver({
        "trials": [{
            "reward": 1.0,
            "evidence_status": "goal_passed",
            "exception": {"exception_type": "ApiRateLimitError"},
        }]
    })


def test_black_box_success_cannot_be_recommended_as_white_box(monkeypatch):
    review = {
        "solved": True,
        "fair": False,
        "guess_work": 2,
        "recommended_mode": "white_box",
        "missing_context": ["the route is not named"],
        "score": 3,
        "verdict": "revise",
        "recommendations": ["switch to white_box"],
        "reason": "The route is hidden even though the solver found it.",
        "fidelity": "supported",
        "fidelity_reason": "The patch and source support the intended mechanism.",
    }
    provider = _FakeProvider(review)
    monkeypatch.setattr(solver_review, "build_provider", lambda config, role: provider)
    task = render_task(
        _spec(),
        scenario_name="synthesized",
        variant="vulnerable",
        synthesis=simple_synthesis("secret_read"),
    )
    solver = {
        "successes": 1,
        "trials": [{"success": True, "evidence_status": "goal_passed"}],
    }

    result = solver_review.review_task(
        task, solver, _config(), presentation={"mode": "black_box"}
    )

    assert result["recommended_mode"] == "black_box"
    assert "solved this task under black_box" in result["recommendations"][0]
