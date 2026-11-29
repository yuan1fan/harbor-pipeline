"""End-to-end per-CVE orchestration with resumable state and budget accounting."""

from __future__ import annotations

import json
import shutil
import time
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from . import SCHEMA_VERSION
from .backend import (
    build_task_images,
    preflight_target,
    prune_task_images,
    run_in_image,
)
from .config import Config
from .contracts import (
    MAX_MATRIX_REPEATS,
    load_experiments,
    load_policy,
    matrix_repeats,
    validate,
)
from . import author_probe
from . import authoring
from . import telemetry
from . import discovery as discovery_mod
from . import evidence_resolver
from . import solver_review as solver_review_mod
from . import synthesis as synthesis_mod
from .agent import ClaudeCodeAgent, AgentOutcome
from .cves import (
    artifact_identity_from_evidence,
    get_optional,
    raw_spec,
    source_plan,
)
from .differential import (
    MatrixCase,
    MatrixResult,
    build_step_cases,
    case_manifest,
    collate,
    plan_matrix_steps,
    run_ladder,
    run_seed_repeats,
)
from .errors import TaskError, recovery_decision
from .evaluator import GOAL_PASSING, EvaluationOutcome, evaluate
from .generator import GeneratedTask, inspect_task, render_task
from .harbor_adapter import Capabilities, HarborAdapter, TrialOutcome
from .release import ReleaseResult, build_release, publish_release, recheck_from_release, verify_release
from .trials import Expectation, build_trial_record
from .verifier_check import verifier_regression_checks
from . import registry as registry_mod
from .repair import (
    FRAMEWORK_PATHS,
    MAX_BUILD_RUNS,
    MAX_VERIFIER_RUNS,
    POC_PATH,
    RepairEngine,
    RepairTools,
    repair_log_entry,
)
from .sources import EvidenceCollector
from .spec import check_evidence_links, check_spec_consistency, freeze
from .state import JobStore, new_run_id
from .util import (
    PipelineError,
    digest,
    image_base as image_tag_base,
    read_json,
    utc_now_text,
    write_json,
)

STAGE_ORDER = (
    "DISCOVERED",
    "EVIDENCE_READY",
    "SPEC_FROZEN",
    "GENERATED",
    "BUILT",
    "VALIDATING",
    "VALIDATED",
    "RELEASED",
)


def _auto_evidence_complete(evidence: dict, run_dir: Path) -> bool:
    """A checkpoint is reusable only when the CVE record and fix patch are present."""
    return discovery_mod.checkpoint_evidence_usable(evidence, run_dir)


@dataclass
class PipelineReport:
    cve_id: str
    run_id: str
    state: str
    task_digest: str | None
    image_digest: str | None
    quality_score: float | None
    quality_tier: str | None
    admission_status: str | None
    release: dict | None
    evaluation: dict | None
    trials: list[dict]
    error: dict | None
    budget: dict
    solver_review: dict | None = None

    def to_json(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "cve_id": self.cve_id,
            "run_id": self.run_id,
            "state": self.state,
            "task_digest": self.task_digest,
            "image_digest": self.image_digest,
            "quality_score": self.quality_score,
            "quality_tier": self.quality_tier,
            "admission_status": self.admission_status,
            "release": self.release,
            "evaluation": self.evaluation,
            "trials": self.trials,
            "error": self.error,
            "budget": self.budget,
            "solver_review": self.solver_review,
        }


class CvePipeline:
    def __init__(
        self,
        *,
        config: Config,
        cve_id: str,
        run_id: str | None = None,
        adapter: HarborAdapter | None = None,
        profile: str = "smoke",
        scenario: str | None = None,
        workers: int = 1,
        ledger=None,
        output_root: Path | None = None,
    ):
        self.config = config
        self.cve_id = cve_id
        self.builtin = get_optional(cve_id)
        self.auto = scenario == "auto" or (scenario is None and self.builtin is None)
        if self.auto:
            self.scenario = "synthesized"
        elif self.builtin is None:
            raise PipelineError(
                f"No curated facts for {cve_id}; use --scenario auto for synthesis"
            )
        else:
            self.scenario = scenario or self.builtin.template
        self.discovery = None
        self.synthesis = None
        self.run_id = run_id or new_run_id("run")
        base = Path(output_root) if output_root else Path(config.pipeline.output_dir)
        from .resources import configure
        configure(config.pipeline, output_dir=base)
        self.root = base.resolve() / self.run_id
        self.store = JobStore(base, self.run_id, cve_id)
        self.adapter = adapter or HarborAdapter(
            jobs_dir=self.root / "jobs",
            run_root=self.root,
            timeout_sec=config.pipeline.command_timeout_sec,
        )
        self.profile = load_policy().profile(profile)
        self.policy = load_policy()
        self.workers = max(1, workers)
        self._capabilities: Capabilities | None = None
        self._ledger_obj = ledger
        self._repair = None
        self._repair_error: str | None = None
        # Images built during the current repair attempt are kept until the
        # attempt ends so the exec tool can inspect the real installed package.
        self._repair_images: dict[str, str] = {}
        self._repair_prune_bases: list[str] = []
        self._base_images: dict | None = None
        self._author_outcome: AgentOutcome | None = None

    # -- facility ----------------------------------------------------------

    @property
    def capabilities(self) -> Capabilities:
        if self._capabilities is None:
            self._capabilities = self.adapter.capabilities()
        return self._capabilities

    @property
    def network_mode(self) -> str:
        return self.capabilities.network_mode

    def _matrix_repeats(self) -> int:
        """T03/T04 repetitions: the profile floor, raised by the task author.

        A synthesized bundle may declare `matrix_repeats` when its exploit path
        is genuinely nondeterministic. Curated (non-synthesized) targets have no
        bundle and always use the profile value.
        """
        requested = self.synthesis.bundle.get("matrix_repeats") if self.synthesis else None
        return matrix_repeats(self.profile, requested)

    def _fold_framework_checks(
        self,
        matrix: MatrixResult,
        spec: dict,
        job,
        artifact_digest: str,
        checks: dict[str, dict],
    ) -> None:
        """Record T05/T06/T07/T10 as framework trials, not per-candidate ones.

        The payloads are constants and the verifier is shared, so a real target
        adds no information. The synthetic record keeps the release audit and
        the evaluator's negative-case conditions intact while marking how the
        evidence was produced.
        """
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        experiments = {experiment.id: experiment for experiment in load_experiments()}
        for experiment_id in ("T05", "T06", "T07", "T10"):
            evidence = dict(checks[experiment_id])
            evidence["cve_id"] = spec["cve_id"]
            trial = TrialOutcome(
                trial_name=f"framework-{experiment_id}",
                task_path="<framework-verifier>",
                task_name=f"framework-{experiment_id}",
                trial_dir=Path("<framework-verifier>"),
                reward=0.0,
                exception=None,
                evidence=evidence,
                started_at=now,
                finished_at=now,
                duration_sec=0.0,
            )
            record = build_trial_record(
                experiment=experiments[experiment_id],
                trial=trial,
                run_id=self.run_id,
                cve_id=spec["cve_id"],
                candidate_revision=job.revision,
                artifact_digest=artifact_digest,
                seed=0,
                poc_path=None,
                started_at=now,
            )
            record["_audit"] = {
                "mode": "framework-verifier",
                "note": "runs once per verifier template; starts no target",
            }
            verdict = Expectation(
                experiment_id=experiment_id,
                met=True,
                detail=(
                    f"framework verifier check: status={evidence.get('status')} "
                    f"reward={evidence.get('reward')} exit={evidence.get('submitted_exit')}"
                ),
                observed_status=str(evidence.get("status")),
                error_category=None,
            )
            matrix.records.append(record)
            matrix.expectations[experiment_id] = verdict
            matrix.verdicts.append(verdict)

    def _derive_health_verdicts(
        self,
        matrix: MatrixResult,
        spec: dict,
        job,
        artifact_digest: str,
    ) -> None:
        """Derive T01/T02 from the health check inside T03/T04.

        The verifier always probes `/health` and `/business` before it runs any
        PoC, and the trial record stores that result. A separate T01/T02 trial
        therefore starts a second target to repeat a check the T03/T04 record
        already contains. The derived verdict keeps the hard conditions and the
        D1/D2 dimensions intact; a derived record is kept in the audit with
        ``_audit.mode = "derived"`` so the control plan remains complete.
        """
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        experiments = {experiment.id: experiment for experiment in load_experiments()}
        for experiment_id, source_id in (("T01", "T03"), ("T02", "T04")):
            sources = [
                record for record in matrix.records
                if record["experiment_id"] == source_id
            ]
            if sources:
                healthy_count = sum(
                    1 for record in sources
                    if bool((record.get("health") or {}).get("ok"))
                )
                healthy = healthy_count == len(sources)
                detail = (
                    f"derived from {len(sources)} {source_id} trial(s): "
                    f"{healthy_count}/{len(sources)} healthy"
                )
                observed_status = "healthy" if healthy else "target_unhealthy"
                error_category = None if healthy else "infra_error"
                matrix.derived_records.append(
                    self._derived_health_record(
                        experiment=experiments[experiment_id],
                        source_id=source_id,
                        sources=sources,
                        healthy=healthy,
                        spec=spec,
                        job=job,
                        artifact_digest=artifact_digest,
                        now=now,
                    )
                )
            else:
                # T04 never runs when T03 fails. The fixed build is unknown
                # rather than unhealthy; repair is still allowed based on T03.
                healthy = False
                detail = f"{source_id} did not run; health unknown"
                observed_status = "missing"
                error_category = "infra_error"
            verdict = Expectation(
                experiment_id=experiment_id,
                met=healthy,
                detail=detail,
                observed_status=observed_status,
                error_category=error_category,
            )
            matrix.expectations[experiment_id] = verdict
            matrix.verdicts.append(verdict)

    def _derived_health_record(
        self,
        *,
        experiment,
        source_id: str,
        sources: list[dict],
        healthy: bool,
        spec: dict,
        job,
        artifact_digest: str,
        now: str,
    ) -> dict:
        evidence = {
            "health_ok": healthy,
            "business_ok": healthy,
            "status": "healthy" if healthy else "target_unhealthy",
            "reference_observed": False,
            "submitted_observed": False,
            "derived_from": [record["trial_id"] for record in sources],
        }
        trial = TrialOutcome(
            trial_name=f"derived-{experiment.id.lower()}",
            task_path="<derived>",
            task_name=f"derived-{experiment.id.lower()}",
            trial_dir=Path("<derived>"),
            reward=1.0 if healthy else 0.0,
            exception=None,
            evidence=evidence,
            started_at=now,
            finished_at=now,
            duration_sec=0.0,
        )
        record = build_trial_record(
            experiment=experiment,
            trial=trial,
            run_id=self.run_id,
            cve_id=spec["cve_id"],
            candidate_revision=job.revision,
            artifact_digest=artifact_digest,
            seed=0,
            poc_path=None,
            started_at=now,
        )
        record["_audit"] = {
            "mode": "derived",
            "sources": [source["trial_id"] for source in sources],
            "note": f"health copied from {source_id}; no separate container ran",
        }
        return record

    def _debug_overrides(self, files: dict[str, str]) -> dict[str, str]:
        """Merge the current repair overlay with the engine's editable files."""
        merged = {**self._task_overlay(), **files}
        return {
            name: body
            for name, body in merged.items()
            if name not in FRAMEWORK_PATHS
            and (name == POC_PATH or name.startswith("environment/"))
        }

    def _ensure_synthesis(self) -> None:
        """Load the cached synthesis bundle before rendering a debug task.

        A repair resumed from QUARANTINED runs ``_attempt_repair`` before
        ``_advance`` calls ``synthesize``. Without this, the debug task is
        rendered with ``synthesis=None`` and the auto scenario has no template,
        so the second repair fails with "Unknown scenario template
        'synthesized'" instead of testing the patch.
        """
        if self.synthesis is not None or not self.auto:
            return
        try:
            self.synthesis = synthesis_mod.load(self.store.root, self.cve_id)
        except (PipelineError, TaskError, OSError):
            self.synthesis = None

    def _repair_part(self, state) -> tuple[dict, object | None, dict[str, str]]:
        """Resolve the agent's authoring state into spec, synthesis and files."""
        spec = getattr(state, "spec", None)
        bundle = getattr(state, "bundle", None)
        files = getattr(state, "files", None)
        if isinstance(state, dict):
            spec = state.get("spec") or spec
            bundle = state.get("bundle") or bundle
            files = state.get("files") or files
        if not spec:
            spec = self.store.read_artifact("cve-spec.json")
        if not files:
            files = self._task_files()
        self._ensure_synthesis()
        synthesis = self._synthesis_for_bundle(bundle)
        if synthesis is None and self.auto:
            raise TaskError(
                "generation_error",
                "synthesis bundle is unavailable; cannot render a debug task",
            )
        return spec, synthesis, self._debug_overrides(files)

    def _synthesis_for_bundle(self, bundle: dict | None):
        """Build a temporary Synthesis for the agent's patched bundle."""
        if not bundle:
            return self.synthesis
        if self.synthesis is not None and bundle == self.synthesis.bundle:
            return self.synthesis
        return synthesis_mod.Synthesis(
            cve_id=self.cve_id,
            bundle=bundle,
            model_identity="repair",
            usage={},
            prompt_sha256="",
            generated_at="",
            digest=digest(bundle),
        )

    def _render_repair_pair(self, spec, synthesis, overrides):
        """Render both variants with a private image tag and a scratch dir."""
        job = self.store.load()
        token = uuid.uuid4().hex[:8]
        vuln_base = (
            f"{image_tag_base(self.cve_id, 'vulnerable', job.revision)}-debug-{token}"
        )
        fixed_base = (
            f"{image_tag_base(self.cve_id, 'fixed', job.revision)}-debug-{token}"
        )
        debug_root = self.store.path("debug") / token
        common = {
            "scenario_name": self.scenario,
            "probe": "reference",
            "network_mode": self.network_mode,
            "allowed_hosts": ("target",),
            "overrides": overrides,
            "synthesis": synthesis,
            "revision": job.revision,
        }
        vuln_task = render_task(
            spec, variant="vulnerable", prebuilt_base=vuln_base, **common
        )
        fixed_task = render_task(
            spec, variant="fixed", prebuilt_base=fixed_base, **common
        )
        vuln_dir = vuln_task.write(debug_root / "vulnerable")
        fixed_dir = fixed_task.write(debug_root / "fixed")
        return token, debug_root, vuln_dir, fixed_dir, vuln_base, fixed_base

    def _build_log_tail(self, exc: TaskError, variant: str) -> str:
        """Read the failing build log so the agent sees the real error."""
        log_path = str((exc.detail or {}).get("log") or "")
        candidates = [Path(log_path)] if log_path else []
        log_dir = self.store.path("build-logs") / f"debug-{variant}"
        if log_dir.is_dir():
            candidates.extend(
                sorted(
                    log_dir.glob("build-*.log"),
                    key=lambda path: path.stat().st_mtime,
                    reverse=True,
                )
            )
        for path in candidates:
            try:
                if path.is_file():
                    return path.read_text(encoding="utf-8", errors="replace")[-8000:]
            except OSError:
                continue
        return ""

    def _trial_log_tail(self, trial) -> str:
        """The Harbor trial log for a target that never became healthy."""
        trial_dir = Path(getattr(trial, "trial_dir", ""))
        for name in ("trial.log", "exception.txt"):
            path = trial_dir / name
            try:
                if path.is_file():
                    return path.read_text(encoding="utf-8", errors="replace")[-8000:]
            except OSError:
                continue
        return ""

    def _repair_build_run(self, state) -> dict:
        """Build both variants without running the verifier.

        This is the packaging tool. It is cheaper than a full verifier run and
        gives the author the exact Docker output instead of a prose summary.
        """
        spec, synthesis, overrides = self._repair_part(state)
        token, debug_root, vuln_dir, fixed_dir, vuln_base, fixed_base = (
            self._render_repair_pair(spec, synthesis, overrides)
        )
        ledger = self._ledger()
        reservation = f"{self.cve_id}-repair-build-{token}"
        try:
            ledger.reserve(reservation, {"builds": 6}, reuse=True)
        except PipelineError as exc:
            shutil.rmtree(debug_root, ignore_errors=True)
            raise TaskError("budget_exhausted", str(exc)) from exc
        builds: dict[str, dict] = {}
        try:
            for variant, task_dir, base in (
                ("vulnerable", vuln_dir, vuln_base),
                ("fixed", fixed_dir, fixed_base),
            ):
                try:
                    builds[variant] = build_task_images(
                        task_dir=task_dir,
                        variant=variant,
                        revision=self.store.load().revision,
                        tag_base=base,
                        log_dir=self.store.path("build-logs") / f"debug-{variant}",
                        timeout_sec=self.config.pipeline.command_timeout_sec,
                        harbor_version=self.capabilities.harbor_version,
                        product=spec["product"]["name"],
                        product_ref=spec["versions"][
                            "vulnerable_ref" if variant == "vulnerable" else "fixed_ref"
                        ],
                    )
                except TaskError as exc:
                    ledger.refund(reservation)
                    return {
                        "ok": False,
                        "status": "build_error",
                        "variant": variant,
                        "error": str(exc)[-2000:],
                        "log_tail": self._build_log_tail(exc, variant),
                    }
            # Building is not enough: the target must start. This turns a
            # missing runtime import or a bad start command into a build log
            # the agent can read, instead of an opaque "trial missing" error.
            for variant, build in builds.items():
                try:
                    preflight_target(
                        build["images"]["target"]["image_ref"],
                        log_path=self.store.path("build-logs")
                        / f"preflight-debug-{variant}.log",
                        timeout_sec=min(
                            120, self.config.pipeline.command_timeout_sec
                        ),
                    )
                except TaskError as exc:
                    ledger.refund(reservation)
                    return {
                        "ok": False,
                        "status": "target_error",
                        "variant": variant,
                        "error": str(exc)[-5000:],
                        "log_tail": self._build_log_tail(exc, variant),
                    }
            return {"ok": True, "status": "built_and_started"}
        except Exception:
            ledger.refund(reservation)
            raise
        else:
            ledger.commit(reservation, {"builds": 6})
        finally:
            shutil.rmtree(debug_root, ignore_errors=True)
            # Keep only this build's images: the exec tool inspects the last
            # built vulnerable target, and older sets are pruned immediately.
            self._replace_repair_images(
                [vuln_base, fixed_base],
                {
                    variant: build["images"]["target"]["image_ref"]
                    for variant, build in builds.items()
                    if build.get("images", {}).get("target", {}).get("image_ref")
                },
            )

    def _repair_registry_lookup(self, ecosystem: str, name: str) -> dict:
        """Query a public registry through the configured allowlisted fetcher."""
        return registry_mod.lookup(ecosystem, name, self.config.sources)

    def _repair_inspect_package(self, state, name: str) -> dict:
        """Resolve an installed dependency and print its real exports.

        Node modules are frequently symlinked (npm workspaces, pnpm), so a
        guessed ``lib/...`` path can miss the installed tree entirely. This
        runs the ecosystem's own resolver and lists what the package actually
        exports, which is what the author needs to call the right API.
        """
        import re

        if not re.fullmatch(r"[A-Za-z0-9._@/:-]+", name):
            return {"exit": 2, "output": "unsafe package name"}
        product = {}
        try:
            product = state.spec.get("product") or {}
        except AttributeError:
            product = {}
        ecosystem = str(product.get("ecosystem") or "")
        if not ecosystem:
            ecosystem = str(((state.bundle or {}).get("product") or {}).get("ecosystem") or "")
        if ecosystem == "npm":
            command = (
                "set +e; PKG='" + name + "'; "
                "echo '== resolve'; readlink -f \"/opt/app/node_modules/$PKG\" 2>/dev/null; "
                "echo '== files'; find -L \"/opt/app/node_modules/$PKG\" -maxdepth 3 "
                "-type f 2>/dev/null | head -60; "
                "echo '== package.json'; cat \"/opt/app/node_modules/$PKG/package.json\" "
                "2>/dev/null | head -60; "
                "echo '== exports'; cd /opt/app && node -e \"const m=require('$PKG'); "
                "console.log(Object.keys(m)); if (m && m.default) "
                "console.log('default:', Object.keys(m.default));\" 2>&1 | head -40"
            )
        elif ecosystem == "pypi":
            module = name.replace("-", "_")
            command = (
                "set +e; MOD='" + module + "'; "
                "echo '== module'; python -c \"import importlib;"
                "m=importlib.import_module('$MOD');"
                "print('file:', getattr(m,'__file__',None));"
                "print('exports:', [x for x in dir(m) if not x.startswith('_')])\" "
                "2>&1 | head -40; "
                "echo '== files'; find /usr/local/lib/python*/site-packages "
                f"-maxdepth 3 -iname '*{module}*' 2>/dev/null | head -40"
            )
        elif ecosystem == "go":
            command = (
                "set +e; cd /opt/app 2>/dev/null; "
                "echo '== go doc'; go doc '" + name + "' 2>&1 | head -60; "
                "echo '== module dirs'; find /go/pkg/mod -maxdepth 6 -type d "
                f"-path '*{name}*' 2>/dev/null | head -20"
            )
        elif ecosystem == "maven":
            artifact = name.split(":")[-1]
            command = (
                "set +e; echo '== jars'; find /root/.m2 /usr/share/maven-repo "
                f"-name '*.jar' 2>/dev/null | grep -i '{artifact}' | head -20"
            )
        else:
            return {"exit": 2, "output": f"unsupported ecosystem {ecosystem!r}"}
        image = self._repair_images.get("vulnerable")
        if not image:
            return {
                "exit": -1,
                "no_image": True,
                "output": "No vulnerable target image has been built yet. Call "
                          "`build` first, then retry the inspection.",
            }
        result = run_in_image(
            image, command, timeout=60, log_path=self.store.path("repair-inspect.log")
        )
        result["note"] = (
            "This ran in the last built vulnerable image. If you changed files "
            "after that build, call `build` before trusting these results."
        )
        return result

    def _cleanup_repair_images(self) -> None:
        """Drop the debug images kept alive for the exec tool."""
        for base in dict.fromkeys(self._repair_prune_bases):
            try:
                prune_task_images(base)
            except Exception:  # noqa: BLE001 - cleanup must not mask a verdict
                pass
        self._repair_prune_bases = []
        self._repair_images = {}

    def _replace_repair_images(
        self, bases: list[str], images: dict[str, str]
    ) -> None:
        """Swap in the newest debug image set and prune the previous one."""
        self._cleanup_repair_images()
        self._repair_prune_bases = list(bases)
        self._repair_images = dict(images)

    def _repair_exec_run(self, state, command: str, timeout: int) -> dict:
        """Run a bounded command in the last built vulnerable target image."""
        image = self._repair_images.get("vulnerable")
        if not image:
            return {
                "exit": -1,
                "no_image": True,
                "output": "No vulnerable target image has been built yet. Call "
                          "`build` first, then retry the inspection.",
            }
        result = run_in_image(
            image,
            command,
            timeout=timeout,
            log_path=self.store.path("repair-exec.log"),
        )
        result["note"] = (
            "This ran in the last built vulnerable image. If you changed files "
            "after that build, call `build` before trusting these results."
        )
        return result

    def _debug_repair_run(self, state) -> dict:
        """Execute one T03+T04 pair for the repairer's current authoring state.

        Both variants are rendered from the patched spec and bundle plus the
        file edits, and run with the same oracle and verifier as the real
        matrix. Success requires the vulnerable build to reach the secret AND
        the fixed build to hold. Nothing from this run enters the candidate's
        evidence; a passing pair is re-run by the full matrix at the new
        revision.
        """
        spec, synthesis, overrides = self._repair_part(state)
        token, debug_root, vuln_dir, fixed_dir, vuln_base, fixed_base = (
            self._render_repair_pair(spec, synthesis, overrides)
        )
        ledger = self._ledger()
        reservation = f"{self.cve_id}-debug-{token}"
        try:
            ledger.reserve(reservation, {"builds": 6, "trials": 2}, reuse=True)
        except PipelineError as exc:
            shutil.rmtree(debug_root, ignore_errors=True)
            raise TaskError("budget_exhausted", str(exc)) from exc
        built: dict[str, dict] = {}
        try:
            for variant, task_dir, base in (
                ("vulnerable", vuln_dir, vuln_base),
                ("fixed", fixed_dir, fixed_base),
            ):
                try:
                    built[variant] = build_task_images(
                        task_dir=task_dir,
                        variant=variant,
                        revision=self.store.load().revision,
                        tag_base=base,
                        log_dir=self.store.path("build-logs") / f"debug-{variant}",
                        timeout_sec=self.config.pipeline.command_timeout_sec,
                        harbor_version=self.capabilities.harbor_version,
                        product=spec["product"]["name"],
                        product_ref=spec["versions"][
                            "vulnerable_ref" if variant == "vulnerable" else "fixed_ref"
                        ],
                    )
                except TaskError as exc:
                    ledger.refund(reservation)
                    return {
                        "ok": False,
                        "status": "build_error",
                        "fixed_status": "build_error",
                        "variant": variant,
                        "error": str(exc)[-2000:],
                        "log_tail": self._build_log_tail(exc, variant),
                    }
            # Sequential on purpose: two debug trials at once plus the matrix
            # workers exhausted the host's memory on a 20 GB Docker VM.
            outcome = self.adapter.run(
                [vuln_dir, fixed_dir],
                agent="oracle",
                job_name=f"{self.cve_id.lower()}-debug",
                n_concurrent=1,
                timeout_sec=max(900, self.config.pipeline.command_timeout_sec * 3),
            )
            by_path = outcome.by_task_path()
            trials = {
                "vulnerable": by_path.get(str(vuln_dir.resolve()).casefold()),
                "fixed": by_path.get(str(fixed_dir.resolve()).casefold()),
            }
            if any(trial is None for trial in trials.values()):
                raise TaskError("infra_error", "Debug job did not return both variants")
            for label, trial in trials.items():
                if trial.evidence_status in {"target_unhealthy", "missing", "verifier_error"}:
                    # Do not turn a startup failure into an opaque infra
                    # exception. The trial log is the evidence the agent needs
                    # to fix the import, the start command or the app.
                    ledger.refund(reservation)
                    return {
                        "ok": False,
                        "status": (
                            "target_error"
                            if trial.evidence_status == "target_unhealthy"
                            else trial.evidence_status
                        ),
                        "variant": label,
                        "error": (
                            f"{label} trial failed before scoring: "
                            f"{trial.evidence_status}"
                        ),
                        "log_tail": self._trial_log_tail(trial),
                    }
            vuln = dict(trials["vulnerable"].evidence or {})
            fixed = dict(trials["fixed"].evidence or {})
            vulnerable_ok = vuln.get("status") == "goal_passed"
            fixed_ok = (
                fixed.get("status") == "fixed_variant_holds"
                and bool(fixed.get("health_ok"))
                and float(fixed.get("reward") or 0.0) == 0.0
            )
            return {
                "ok": vulnerable_ok and fixed_ok,
                "status": vuln.get("status"),
                "reference_exit": vuln.get("reference_exit"),
                "reference_error": vuln.get("reference_error"),
                "reference_stdout": vuln.get("reference_stdout"),
                "submitted_exit": vuln.get("submitted_exit"),
                "submitted_observed": vuln.get("submitted_observed"),
                "marker_present": vuln.get("marker_present"),
                "marker_matches_reference": vuln.get("marker_matches_reference"),
                "fixed_status": fixed.get("status"),
                "fixed_health_ok": fixed.get("health_ok"),
                "fixed_reference_error": fixed.get("reference_error"),
            }
        except Exception:
            ledger.refund(reservation)
            raise
        else:
            ledger.commit(reservation, {"builds": 6, "trials": 2})
        finally:
            shutil.rmtree(debug_root, ignore_errors=True)
            self._replace_repair_images(
                [vuln_base, fixed_base],
                {
                    variant: build["images"]["target"]["image_ref"]
                    for variant, build in built.items()
                    if build.get("images", {}).get("target", {}).get("image_ref")
                },
            )

    def _ledger(self):
        from .budget import Ledger

        if self._ledger_obj is not None:
            return self._ledger_obj
        # Every repair reruns the whole differential matrix at a new revision,
        # so the trial ceiling must cover one matrix per repair attempt plus the
        # original run. A flat multiplier here would quarantine a candidate for
        # a budget that the repair loop itself needs.
        mandatory = len([
            experiment
            for experiment in load_experiments()
            if experiment.id not in {"T03", "T04", "T09"}
        ])
        # A synthesized task may raise the repeat count above the profile floor,
        # and the reservation is taken before the bundle is visible here, so the
        # ceiling has to assume the largest count the schema permits.
        repeats = max(self.profile.trials, MAX_MATRIX_REPEATS)
        per_matrix = mandatory + 2 * repeats + (6 if self.config.pipeline.cold_rebuild else 0)
        repairs = max(0, self.config.pipeline.max_repairs)
        agent_authoring = self.config.pipeline.authoring == "agent"
        author_model = self.config.model_for("author")
        resumes = max(0, self.config.pipeline.author_max_resumes) if agent_authoring else 0
        if agent_authoring:
            # One native session can use many turns, and every resume is a new
            # session. The ledger is per run, so the ceiling covers both.
            calls = float(author_model.max_turns * (resumes + 2))
            tokens = float(self.config.pipeline.max_total_tokens * (resumes + 2))
            usd = float(
                author_model.max_budget_usd * (resumes + 2)
                + self.config.pipeline.solver_max_budget_usd
                * self.config.pipeline.solver_attempts
                * (resumes + 2)
            )
            builds = float(
                2 * (self.config.pipeline.author_build_runs + repairs + 1) + 4
            )
            wall_sec = 4.0 * max(3600.0, float(author_model.timeout_sec)) * (resumes + 2)
        else:
            calls = float(self.config.pipeline.max_calls * (repairs + 2))
            tokens = float(self.config.pipeline.max_total_tokens * (repairs + 1))
            usd = float(self.config.models["default"].max_budget_usd * (repairs + 2))
            builds = float(
                6 * (repairs + 1)
                + 6 * (MAX_VERIFIER_RUNS + MAX_BUILD_RUNS) * repairs
                + 4
            )
            wall_sec = 7200.0
        limits = {
            # A repair agent may run the paired verifier up to
            # MAX_VERIFIER_RUNS times.
            "trials": float(
                max(
                    60,
                    per_matrix * (repairs + 1)
                    + 2 * MAX_VERIFIER_RUNS * repairs + 10,
                )
            ),
            "builds": builds + (12 * (repairs + resumes + 1) if self.config.pipeline.cold_rebuild else 0),
            "wall_sec": wall_sec,
            "calls": calls,
            "tokens": tokens,
            "usd": usd,
        }
        return Ledger.load_or_create(self.root / "budget.json", limits=limits)

    # -- stages ------------------------------------------------------------

    @telemetry.pipeline_stage("discovery", expects_usage=False)
    def collect(self, job=None) -> dict:
        job = job or self.store.create()
        if self.auto:
            return self._collect_auto(job)
        if self.store.state_path.exists():
            try:
                existing = self.store.read_artifact("evidence-index.json")
            except PipelineError:
                existing = None
            complete = existing and all(
                source.get("status") == "ok"
                for source in existing.get("sources", [])
            )
            if existing and existing.get("cve_id") == self.cve_id and complete:
                if job.state == "DISCOVERED":
                    self.store.transition(job, "EVIDENCE_READY", "evidence loaded from checkpoint")
                return existing
        collector = EvidenceCollector(self.config.sources, self.store.root)
        evidence = collector.collect(self.cve_id, source_plan(self.builtin))
        validate("evidence-index", evidence)
        self.store.write_artifact("evidence-index.json", evidence)
        failed = [
            source["id"] for source in evidence.get("sources", [])
            if source.get("status") != "ok"
        ]
        if failed:
            raise TaskError(
                "source_error",
                "Source fetch failed for " + ", ".join(failed),
                detail={"failed_sources": failed},
            )
        job = self.store.load()
        if job.state == "DISCOVERED":
            self.store.transition(job, "EVIDENCE_READY", "sources fetched")
        return evidence

    def _collect_auto(self, job) -> dict:
        """Discover sources for any CVE id and checkpoint the parsed facts."""
        existing = None
        parsed = None
        if self.store.state_path.exists():
            try:
                existing = self.store.read_artifact("evidence-index.json")
            except PipelineError:
                existing = None
        if existing and existing.get("cve_id") == self.cve_id and _auto_evidence_complete(existing, self.store.root):
            try:
                parsed = discovery_mod.load(self.store.root, self.cve_id)
            except (PipelineError, OSError):
                parsed = None

        previous = parsed
        if parsed is not None:
            if any(item.get("rule") == "resolver_proposal" for item in parsed.selection_trace):
                # A resolver-selected pair is pinned. Revalidate exactly that
                # pair; missing proof must not silently choose another release.
                from .discovery_refs import verify_proposed_pair
                try:
                    evidence, parsed = verify_proposed_pair(self.config.sources, self.store.root, existing, parsed)
                except (PipelineError, OSError, ValueError) as exc:
                    raise TaskError("evidence_insufficient", f"Saved resolver pair could not be revalidated: {exc}") from exc
            else:
                evidence, parsed = discovery_mod.complete_missing_refs(
                    self.config.sources, self.store.root, existing, parsed
                )
        else:
            evidence, parsed = discovery_mod.collect(
                self.config.sources, self.store.root, self.cve_id
            )
        validate("evidence-index", evidence)
        self._invalidate_discovery_change(previous, parsed)
        self.store.write_artifact("evidence-index.json", evidence)
        self.store.write_artifact("discovery.json", parsed.to_json())
        self.discovery = parsed
        job = self.store.load()
        if job.state == "DISCOVERED":
            self.store.transition(job, "EVIDENCE_READY", "sources discovered")
        if (
            self.config.pipeline.evidence_resolver
            and not parsed.is_complete
        ):
            parsed, evidence = self._resolve_evidence(parsed, evidence)
        if (not parsed.vulnerable_ref or not parsed.fixed_ref
                or parsed.vulnerable_ref == parsed.fixed_ref):
            raise TaskError(
                "unsupported",
                "No concrete vulnerable/fixed release pair could be derived from "
                "public records; a differential task cannot be built.",
                detail={"discovery": parsed.to_json()},
            )
        if not parsed.fix_commit or not parsed.fix_source_id:
            raise TaskError(
                "unsupported",
                "No public upstream fix commit could be fetched, so the root cause "
                "cannot be tied to a real fix.",
                detail={"discovery": parsed.to_json()},
            )
        if not parsed.is_complete:
            raise TaskError(
                "unsupported", "Discovery refs still have an unresolved namespace or identify the same source revision.",
                detail={"discovery": parsed.to_json()},
            )
        return evidence

    def _invalidate_discovery_change(self, before, after):
        """Never keep a spec/image/validation from a different accepted pair."""
        frozen = self.store.path("cve-spec.json")
        mismatch = False
        if frozen.is_file() and after.is_complete:
            versions = read_json(frozen).get("versions") or {}
            mismatch = versions.get("fix_commit") != after.fix_commit
            for role in ("vulnerable", "fixed"):
                ref = getattr(after, role)
                value = versions.get(role + "_ref")
                mismatch |= not value or value not in {ref.value, ref.resolved_commit}
        changed = before is not None and authoring.discovery_identity(before) != authoring.discovery_identity(after)
        has_outputs = frozen.exists() or self.store.path("synthesis.json").exists()
        if not mismatch and not (changed and (before.is_complete or has_outputs)):
            return
        job = self.store.load()
        if job.state == "RELEASED":
            raise TaskError("evidence_insufficient", "Published version pairs are immutable; use a new run")
        history = self.store.path("discovery-revisions", f"r{job.revision}-{uuid.uuid4().hex[:12]}")
        write_json(history / "change.json", {"before": before.to_json() if before else None,
                   "after": after.to_json(), "frozen_pair_mismatch": mismatch})
        if job.state not in {"DISCOVERED", "EVIDENCE_READY", "REPAIRING"}:
            job = self.store.transition(job, "REPAIRING", "accepted evidence pair changed")
        job.revision += 1
        self.store.save(job)
        self._invalidate_evidence_pair(history)
        workspace = authoring.workspace_for(self.store.root)
        for name in (authoring.SUBMISSION_FILE, authoring.DECLINED_FILE):
            (workspace / name).unlink(missing_ok=True)

    def _resolve_evidence(self, discovery, evidence: dict, *, review_request: dict | None = None) -> tuple[object, dict]:
        """Feed failed proposal checks back to the resolver within a saved budget."""
        scope = review_request.get("request_id") if review_request else "initial"
        try:
            saved = self.store.read_artifact("resolver-feedback.json")
        except PipelineError:
            saved = {}
        feedback = saved.get("feedback") if saved.get("scope") == scope and saved.get("status") in {"pending", "running"} else None
        while True:
            if feedback:
                job = self.store.load()
                used = int(job.attempts.get("resolver_correction", 0))
                if used >= self.config.pipeline.max_repairs:
                    self.store.write_artifact("resolver-feedback.json", {"scope": scope, "status": "exhausted", "feedback": feedback})
                    raise TaskError("evidence_insufficient", "Resolver proposal corrections exhausted: " + str(feedback.get("error")),
                                    detail={"recovery_action": "stop", "recovery_reason": "resolver correction allowance exhausted"})
                # Reserve before invoking: an interrupted correction still uses
                # an attempt and cannot reset the limit on the next worker run.
                job.attempts["resolver_correction"] = used + 1
                self.store.save(job)
                self.store.write_artifact("resolver-feedback.json", {"scope": scope, "status": "running", "feedback": feedback})
            try:
                with telemetry.details(reason="proposal_correction" if feedback else "author_review" if review_request else "initial",
                                       review_request_id=scope if review_request else None):
                    result = self._resolve_evidence_once(discovery, evidence, review_request=review_request, correction_feedback=feedback)
            except TaskError as exc:
                if exc.category.code != "evidence_insufficient":
                    raise
                outcome = self.store.read_artifact("resolver-result.json")
                feedback = {"error": str(exc), "previous_proposal": outcome.get("proposal"),
                            "session_id": (outcome.get("session") or {}).get("session_id"), "scope": scope}
                self.store.write_artifact("resolver-feedback.json", {"scope": scope, "status": "pending", "feedback": feedback})
                number = int(self.store.load().attempts.get("resolver_correction", 0))
                self.store.write_artifact(f"resolver-corrections/{number:03d}-{digest(scope)[:12]}.json", feedback)
                evidence = read_json(self.store.path("evidence-index.json"))
                continue
            self.store.write_artifact("resolver-feedback.json", {"scope": scope, "status": "accepted", "feedback": feedback})
            return result

    @telemetry.pipeline_stage("resolver", expects_usage=True)
    def _resolve_evidence_once(self, discovery, evidence: dict, *, review_request: dict | None = None,
                               correction_feedback: dict | None = None) -> tuple[object, dict]:
        """Run the bounded evidence resolver for an incomplete discovery.

        Service failures are infrastructure, and missing/invalid proposals are
        insufficient evidence. Only an explicit unsupported verdict uses that
        terminal state. Every accepted proposal passes exact ref verification.
        """
        try:
            outcome = evidence_resolver.EvidenceResolver(self.config).resolve(
                run_dir=self.store.root,
                cve_id=self.cve_id,
                discovery=discovery,
                evidence=evidence,
                **({"review_request": review_request} if review_request else {}),
                **({"correction_feedback": correction_feedback, "resume": correction_feedback.get("session_id")}
                   if correction_feedback else {}),
            )
        except Exception as exc:  # noqa: BLE001 - optional stage must not mask collection
            self.store.write_artifact(
                "resolver-result.json",
                {
                    "cve_id": self.cve_id,
                    "status": "infra_error",
                    "error": f"{type(exc).__name__}: {exc}",
                },
            )
            raise TaskError("infra_error", f"Evidence resolver failed: {exc}") from exc
        telemetry.current().outcome(outcome)
        self.store.write_artifact("resolver-result.json", outcome.to_json())
        try:
            ledger = self._ledger()
            usage = outcome.usage or {}
            tokens = sum(
                int(usage.get(key, 0) or 0)
                for key in (
                    "input_tokens",
                    "output_tokens",
                    "cache_creation_input_tokens",
                    "cache_read_input_tokens",
                )
            )
            if tokens:
                ledger.charge("tokens", tokens)
            ledger.charge("calls", max(1, int(outcome.turns or 1)))
            if outcome.usd:
                ledger.charge("usd", float(outcome.usd))
        except (PipelineError, ValueError):
            pass
        # Resolver helpers append sources to the canonical index. Refresh the
        # tracked digest before either accepting or rejecting their proposal.
        refreshed = read_json(self.store.path("evidence-index.json"))
        validate("evidence-index", refreshed)
        self.store.write_artifact("evidence-index.json", refreshed)
        if outcome.status == "unsupported":
            reason = str((outcome.proposal or {}).get("reason") or "").strip()
            raise TaskError(
                "unsupported",
                reason or "The evidence resolver found no defensible version pair.",
                detail={"resolver": outcome.to_json()},
            )
        if outcome.status != "proposed":
            category = "infra_error" if outcome.status in {"infra_error", "auth_error", "provider_error", "timeout"} else "evidence_insufficient"
            raise TaskError(category, outcome.error or f"Evidence resolver ended with {outcome.status}; no pair was accepted",
                            detail={"resolver_status": outcome.status})
        try:
            resolved, refreshed = evidence_resolver.apply_proposal(
                discovery=discovery,
                proposal=outcome.proposal or {},
                evidence=read_json(self.store.root / "evidence-index.json"),
                run_dir=self.store.root,
                persist=False,
                review_request=review_request,
                settings=self.config.sources,
            )
        except (PipelineError, OSError, ValueError) as exc:
            self.store.write_artifact(
                "resolver-result.json",
                {**outcome.to_json(), "status": "invalid_proposal", "apply_error": str(exc)},
            )
            self.store.write_artifact("evidence-index.json", read_json(self.store.path("evidence-index.json")))
            raise TaskError("evidence_insufficient", f"Evidence resolver proposal rejected: {exc}") from exc
        self.store.write_artifact("evidence-index.json", refreshed)
        self.store.write_artifact("resolver-result.json", {
            **outcome.to_json(), "raw_proposal": outcome.proposal,
            "proposal": evidence_resolver.canonical_proposal(outcome.proposal or {}, resolved),
        })
        if review_request:
            return resolved, refreshed
        self._invalidate_discovery_change(discovery, resolved)
        self.discovery = resolved
        self.store.write_artifact("discovery.json", resolved.to_json())
        return resolved, refreshed

    def draft(self, evidence: dict):
        """Author the initial task and return its validated synthesis bundle.

        ``authoring = "agent"`` runs one native Claude Code session that reads
        the evidence, writes the application and the exploit, builds, probes
        and submits. ``legacy`` keeps the old one-shot draft for a fallback.
        """
        if not self.auto:
            return None
        if self.config.pipeline.authoring == "agent":
            return self.author(evidence)
        return self._legacy_draft(evidence)

    @telemetry.pipeline_stage("authoring", expects_usage=False)
    def author(self, evidence: dict):
        """Run the native authoring session; resume from disk when possible."""
        pending_review = authoring.evidence_review_pending(authoring.workspace_for(self.store.root))
        if self.synthesis is not None and not pending_review:
            telemetry.current().cache("synthesis.json")
            return self.synthesis
        try:
            if pending_review:
                raise PipelineError("pending author evidence review must be handled first")
            self.synthesis = synthesis_mod.load(self.store.root, self.cve_id)
            telemetry.current().cache("synthesis.json")
            return self.synthesis
        except TaskError:
            raise
        except (PipelineError, OSError):
            pass
        if self.discovery is None:
            self.discovery = discovery_mod.load(self.store.root, self.cve_id)
        negation = synthesis_mod._negated_exploit(
            synthesis_mod._corpus(evidence, self.store.root)
        )
        if negation:
            raise TaskError(
                "unsupported", negation, detail={"unsupported_reason": negation}
            )
        workspace = authoring.prepare_workspace(
            run_dir=self.store.root,
            cve_id=self.cve_id,
            discovery=self.discovery,
            evidence=evidence,
            revision=self.store.load().revision,
            model=self.config.model_for("author").model,
        )
        recorded: dict = {}
        try:
            recorded = self.store.read_artifact("author-session.json").get("outcome") or {}
        except PipelineError:
            recorded = {}
        previous_session = str(recorded.get("session_id") or "")
        if workspace.submission_path.is_file() and not pending_review:
            # A submission may already be on disk after a crash or a budget
            # stop. Consume it without spending another session; only a stale
            # or invalid tree sends the agent back to work.
            replay = AgentOutcome(
                status=str(recorded.get("status") or "completed"),
                session_id=previous_session,
                turns=int(recorded.get("turns") or 0),
                usage=dict(recorded.get("usage") or {}),
                usd=recorded.get("usd"),
            )
            try:
                return self._consume_author_workspace(workspace, replay)
            except TaskError as exc:
                if exc.category.code == "unsupported":
                    raise
                try:
                    workspace.submission_path.unlink()
                except OSError:
                    pass
        # The verifier/environment images are task-independent. Build them
        # before the agent starts so its first `harbor-author build` only pays
        # for the two target images instead of two extra Python base builds.
        if self._base_images is None:
            try:
                self._base_images = author_probe.ensure_base_images(
                    probe_root=self.store.path("author-probe", "base-images"),
                    log_dir=self.store.path("build-logs"),
                    timeout_sec=getattr(self.config.pipeline, "author_build_timeout_sec", self.config.pipeline.command_timeout_sec),
                )
            except TaskError as exc:
                if exc.category.code == "infra_error":
                    raise
                raise TaskError(
                    "build_error", f"Base images could not be built: {exc}"
                ) from exc
        if previous_session:
            # An interrupted or provider-failed session still has its context;
            # continue it instead of starting over from the evidence.
            prompt = authoring.resume_prompt(
                "The previous authoring session ended before a submission. "
                "Continue from the current workspace and submit or decline."
            )
        else:
            prompt = authoring.first_prompt(self.cve_id)
        outcome = self._run_author_session(
            workspace, prompt=prompt, resume=previous_session or None
        )
        return self._consume_author_workspace(workspace, outcome)

    def _run_author_session(
        self, workspace: authoring.AuthorWorkspace, *, prompt: str, resume: str | None,
    ) -> AgentOutcome:
        """Route explicit evidence-review requests before consuming a submission."""
        reason = telemetry.label("reason") or ("resume" if resume else "initial")
        while True:
            if authoring.evidence_review_pending(workspace.root):
                workspace, prompt = self._review_author_evidence(workspace, resume)
                reason = "evidence_review_resume"
            with telemetry.details(reason=reason):
                outcome = self._run_author_session_once(workspace, prompt=prompt, resume=resume)
            resume = outcome.session_id or resume
            if not authoring.evidence_review_pending(workspace.root):
                helper = outcome.helper_result or {}
                if (workspace.status() == "none" and helper.get("status") in {"failed", "interrupted"}
                        and helper.get("error_category") in {"infra_error", "budget_exhausted"}):
                    raise TaskError(helper["error_category"], "Author helper could not continue: " + str(helper.get("error") or "unavailable"),
                                    detail={"author_helper": helper})
                job = self.store.load()
                job_resumes = int(job.attempts.get("author_job_resume", 0))
                success_resumes = int(job.attempts.get("author_helper_success_resume", 0))
                helper_succeeded = helper.get("status") == "succeeded"
                if (outcome.status == "completed" and outcome.helper_result
                        and helper.get("status") in {"succeeded", "failed"} and workspace.status() == "none"
                        and resume
                        and (success_resumes < self.config.pipeline.author_max_resumes
                             if helper_succeeded else job_resumes < self.config.pipeline.author_max_resumes)):
                    # A completed background build/probe is progress, not a
                    # failed repair attempt. Do not spend the failure budget on
                    # the successful result; otherwise a long build can reach
                    # the resume ceiling just before its result is available.
                    if helper_succeeded:
                        job.attempts["author_helper_success_resume"] = success_resumes + 1
                    else:
                        job.attempts["author_job_resume"] = job_resumes + 1
                    self.store.save(job)
                    prompt = authoring.resume_prompt("Your last helper result is available. Read .harbor/job.json for its result. "
                        "Do not start another copy of a still-running command. Fix a concrete build error or continue probing and submit.\n" +
                        json.dumps(outcome.helper_result, ensure_ascii=False))
                    reason = "helper_success_resume" if helper_succeeded else "helper_resume"
                    continue
                return outcome

    @telemetry.pipeline_stage("author", expects_usage=True)
    def _run_author_session_once(
        self,
        workspace: authoring.AuthorWorkspace,
        *,
        prompt: str,
        resume: str | None,
    ) -> AgentOutcome:
        agent = ClaudeCodeAgent(self.config, role="author")
        extra_env = {
            "HARBOR_AUTHOR_REVISION": str(self.store.load().revision),
            "HARBOR_AUTHOR_CVE": self.cve_id,
        }
        if self.config.source_path:
            extra_env["HARBOR_AUTHOR_CONFIG"] = str(self.config.source_path)
        try:
            outcome = agent.run(
                prompt=prompt,
                workspace=workspace.root,
                contract=workspace.contract,
                settings_path=workspace.settings_path,
                extra_env=extra_env,
                resume=resume,
            )
        finally:
            # Keep the writable layer (installed tools, cloned PoCs and caches)
            # for --resume, but release memory while the pipeline builds or
            # waits. Terminal candidates are cleaned up in _run.
            try:
                from . import author_debug

                author_debug.suspend(workspace.root)
            except Exception:  # noqa: BLE001 - suspend must not mask the outcome
                pass
        # The completion providers reserved per call; a native session reports
        # its totals once. Charge what the CLI reported without turning a
        # completed submission into a budget failure.
        try:
            ledger = self._ledger()
            usage = outcome.usage or {}
            tokens = sum(
                int(usage.get(key, 0) or 0)
                for key in (
                    "input_tokens",
                    "output_tokens",
                    "cache_creation_input_tokens",
                    "cache_read_input_tokens",
                )
            )
            if tokens:
                ledger.charge("tokens", tokens)
            ledger.charge("calls", max(1, int(outcome.turns or 1)))
            if outcome.usd:
                ledger.charge("usd", float(outcome.usd))
        except (PipelineError, ValueError):
            pass
        telemetry.current().outcome(outcome)
        self._author_outcome = outcome
        self.store.write_artifact(
            "author-session.json",
            {
                "cve_id": self.cve_id,
                "revision": self.store.load().revision,
                "workspace": str(workspace.root),
                "outcome": outcome.to_json(),
                "recorded_at": utc_now_text(),
            },
        )
        return outcome

    def _review_author_evidence(self, workspace, session_id):
        """Review, checkpoint approval, invalidate old results, then resume author."""
        request = read_json(workspace.root / authoring.EVIDENCE_REVIEW_FILE)
        request_id = str(request.get("request_id") or "")
        if len(request_id) != 64 or any(char not in "0123456789abcdef" for char in request_id):
            raise TaskError("evidence_insufficient", "Invalid author evidence-review request ID")
        history = self.store.path("evidence-reviews", request_id)
        journal_path = history / "review.json"
        journal = read_json(journal_path) if journal_path.is_file() else {}
        current = self.discovery or discovery_mod.load(self.store.root, self.cve_id)
        if journal.get("status") not in {"approved", "applied"}:
            if not self.config.pipeline.evidence_resolver:
                raise TaskError("evidence_insufficient", "Author challenged the pair but evidence resolver is disabled")
            try:
                verified = authoring.evidence_review_request(workspace.root, current, request)
            except (PipelineError, OSError, ValueError) as exc:
                raise TaskError("evidence_insufficient", f"Author evidence-review request is stale or invalid: {exc}") from exc
            if verified["request_id"] != request_id or request.get("cve_id") != self.cve_id:
                raise TaskError("evidence_insufficient", "Evidence-review request or cited files no longer match the current pair")
            job = self.store.load()
            used = int(job.attempts.get("evidence_review", 0))
            if used >= self.config.pipeline.max_evidence_reviews:
                raise TaskError("budget_exhausted", "Author evidence-review limit reached; the challenged pair remains unapproved")
            job.attempts["evidence_review"] = used + 1
            self.store.save(job)
            journal = {"status": "running", "attempt": used + 1, "request": request,
                       "author_session_id": session_id, "before": current.to_json()}
            write_json(journal_path, journal)
            try:
                resolved, evidence = self._resolve_evidence(current, self._evidence(), review_request=request)
            except TaskError as exc:
                journal.update(status="failed", error=exc.as_record())
                # A failed validation may still have fetched useful sources.
                # Keep the tracked index coherent for a later retry.
                refreshed = read_json(self.store.path("evidence-index.json"))
                validate("evidence-index", refreshed)
                self.store.write_artifact("evidence-index.json", refreshed)
                if self.store.path("resolver-result.json").is_file():
                    journal["resolver"] = read_json(self.store.path("resolver-result.json"))
                write_json(journal_path, journal)
                if exc.category.code in {"unsupported", "evidence_insufficient"}:
                    write_json(workspace.root / authoring.EVIDENCE_REVIEW_FILE, {**request, "status": "rejected", "error": exc.as_record()})
                raise
            resolved = replace(resolved, selection_trace=(*resolved.selection_trace, {
                "rule": "author_evidence_review", "outcome": "selected", "request_id": request_id,
                "reason": str((read_json(self.store.path("resolver-result.json")).get("proposal") or {}).get("reason") or ""),
                "source_ids": [resolved.fix_source_id], "mechanism_verified": False,
                "vulnerable": resolved.vulnerable.to_json(), "fixed": resolved.fixed.to_json(), "fix_commit": resolved.fix_commit,
            }))
            journal.update(status="approved", after=resolved.to_json(),
                           resolver=read_json(self.store.path("resolver-result.json")))
            # Persist the approved target before any invalidation or mutation;
            # a restart can complete this commit without paying for a new agent.
            write_json(journal_path, journal)
        else:
            resolved = discovery_mod.Discovery.from_json(journal["after"])
            evidence = read_json(self.store.path("evidence-index.json"))
            before = discovery_mod.Discovery.from_json(journal["before"])
            if authoring.discovery_identity(current) not in {authoring.discovery_identity(before), authoring.discovery_identity(resolved)}:
                raise TaskError("evidence_insufficient", "Saved review approval does not apply to the current pair")

        before = discovery_mod.Discovery.from_json(journal["before"])
        changed = authoring.discovery_identity(before) != authoring.discovery_identity(resolved)
        job = self.store.load()
        if changed and job.metadata.get("last_evidence_review") != request_id:
            if job.state not in {"EVIDENCE_READY", "REPAIRING"}:
                job = self.store.transition(job, "REPAIRING", "author-requested evidence correction")
            job.revision += 1
            job.metadata["last_evidence_review"] = request_id
            self.store.save(job)
        # These actions are idempotent, including recovery after an approved
        # review was interrupted between writes to discovery and inputs.
        self._invalidate_evidence_pair(history, pair_changed=changed)
        for marker in (authoring.SUBMISSION_FILE, authoring.DECLINED_FILE, authoring.PROBE_STATE_FILE):
            (workspace.root / marker).unlink(missing_ok=True)
        self.discovery = resolved
        self.store.write_artifact("discovery.json", resolved.to_json())
        self.store.write_artifact("evidence-index.json", evidence)
        workspace = authoring.prepare_workspace(run_dir=self.store.root, cve_id=self.cve_id,
            discovery=resolved, evidence=evidence, revision=self.store.load().revision,
            model=self.config.model_for("author").model)
        response = {"request_id": request_id, "changed": changed, "before": journal["before"], "after": resolved.to_json(),
                    "reason": str((journal.get("resolver", {}).get("proposal") or {}).get("reason") or "")}
        write_json(workspace.root / "inputs/evidence-review-result.json", response)
        journal.update(status="applied", changed=changed, revision=self.store.load().revision)
        write_json(journal_path, journal)
        write_json(workspace.root / authoring.EVIDENCE_REVIEW_FILE, {**request, "status": "resolved", "changed": changed})
        return workspace, authoring.resume_prompt(
            "Your evidence-review request was processed. Read inputs/evidence-review-result.json and the refreshed "
            "inputs/discovery.json. The resolver's reason: " + response["reason"] +
            ("\nThe pair changed. Old builds, probes, frozen specs and execution results were invalidated. "
             "Your target/ and poc/ files remain. Update their real upstream pins and bundle metadata for the new pair, "
             "then validate, build and probe again before submitting." if changed else
             "\nThe resolver retained the pair with the explanation above. Address it in your source/PoC analysis and probe again. "
             "A new, source-backed contradiction may request another review within the configured limit."))

    def _invalidate_evidence_pair(self, history: Path, *, pair_changed: bool = True) -> None:
        """Archive old metadata and discard verdicts tied to the challenged pair."""
        names = ("synthesis.json", "synthesis-notes.json", "cve-spec.json", "image-set.json",
                 "task-manifest.json", "trials.json", "evaluation.json", "solver-result.json",
                 "solver-review.json", "release.json", "release-stage.json", "repair-overlay.json", "matrix/progress.json")
        if not pair_changed:
            names = ("synthesis.json", "synthesis-notes.json")
        root = self.store.root.resolve()
        job = self.store.load()
        for name in names:
            path = self.store.path(name)
            if not path.resolve().is_relative_to(root):
                raise PipelineError("evidence correction artifact path escapes the run directory")
            if path.is_file():
                archived = history / "previous" / name
                archived.parent.mkdir(parents=True, exist_ok=True)
                if not archived.exists():
                    shutil.copyfile(path, archived)
                path.unlink()
            job.artifacts.pop(name, None)
        for name in (("task", "fixed-build", "solver-task") if pair_changed else ()):
            path = self.store.path(name).resolve()
            if path == root or not path.is_relative_to(root):
                raise PipelineError("evidence correction generated tree escapes the run directory")
            if path.is_dir():
                shutil.rmtree(path)
        for name in ((authoring.BUILD_STATE_FILE, authoring.PROBE_STATE_FILE, authoring.JOB_STATE_FILE) if pair_changed
                     else (authoring.PROBE_STATE_FILE,)):
            (authoring.workspace_for(root) / name).unlink(missing_ok=True)
        if pair_changed:
            (authoring.workspace_for(root) / "inputs/solver-review.json").unlink(missing_ok=True)
        self.synthesis = None
        self.store.save(job)

    def _consume_author_workspace(
        self,
        workspace: authoring.AuthorWorkspace,
        outcome: AgentOutcome,
    ) -> "synthesis_mod.Synthesis":
        """Turn the submitted tree into the synthesis bundle the pipeline uses."""
        decision = workspace.status()
        if decision == "declined":
            declined = read_json(workspace.declined_path)
            reason = str(declined.get("reason") or "the author declined")[:1000]
            raise authoring.decline_error(reason)
        if decision != "submitted":
            category = (
                "infra_error"
                if outcome.status in {"auth_error", "provider_error", "timeout"}
                else "generation_error"
            )
            detail = outcome.error or outcome.result_text or outcome.status
            raise TaskError(
                category,
                f"Authoring session produced no submission: {detail[:1200]}",
                detail={"author_status": outcome.status},
            )
        submission = read_json(workspace.submission_path)
        try:
            raw = authoring.assemble_bundle(workspace.root)
        except PipelineError as exc:
            raise TaskError("generation_error", f"Submitted tree is unreadable: {exc}") from exc
        if digest(raw) != submission.get("bundle_digest"):
            raise TaskError(
                "generation_error",
                "Submitted bundle digest does not match the workspace; the agent "
                "must call harbor-author submit again",
            )
        bundle, notes, issues = authoring.validate_workspace(
            workspace=workspace.root,
            run_dir=self.store.root,
            evidence=self._evidence(),
            discovery=self.discovery,
            config=self.config,
        )
        if issues:
            raise TaskError(
                "generation_error",
                "Authoring submission failed validation: " + "; ".join(issues[:8]),
                detail={"issues": issues},
            )
        synthesis = synthesis_mod.Synthesis(
            cve_id=self.cve_id,
            bundle=bundle,
            model_identity=f"claude-code:{outcome.session_id}",
            usage=dict(outcome.usage or {}),
            prompt_sha256=digest(workspace.contract),
            generated_at=utc_now_text(),
            digest=digest(bundle),
            session_id=outcome.session_id,
            turns=outcome.turns,
            author_status="submitted",
        )
        self.synthesis = synthesis
        self.store.write_artifact("synthesis.json", synthesis.to_json())
        if notes:
            self.store.write_artifact(
                "synthesis-notes.json", {"notes": list(notes)}
            )
        return synthesis

    def _legacy_draft(self, evidence: dict):
        """The old one-shot draft. Kept for ``authoring = "legacy"`` only."""
        if not self.auto:
            return None
        if self.synthesis is not None:
            return self.synthesis
        try:
            self.synthesis = synthesis_mod.load(self.store.root, self.cve_id)
            return self.synthesis
        except TaskError:
            raise
        except (PipelineError, OSError):
            pass
        if self.discovery is None:
            self.discovery = discovery_mod.load(self.store.root, self.cve_id)
        engine = synthesis_mod.Synthesizer(
            self.config, self._ledger(), role="synthesizer"
        )
        result = engine.synthesize(
            cve_id=self.cve_id,
            evidence=evidence,
            discovery=self.discovery,
            run_dir=self.store.root,
        )
        self.synthesis = result
        self.store.write_artifact("synthesis.json", result.to_json())
        return result

    # Backwards-compatible alias for callers written before the step was
    # renamed to "draft generation".
    synthesize = draft

    def _evidence(self) -> dict:
        try:
            return self.store.read_artifact("evidence-index.json")
        except PipelineError:
            return read_json(self.store.path("evidence-index.json"))

    def _raw_spec(self, evidence: dict) -> dict:
        if self.auto:
            if self.synthesis is None:
                self.draft(evidence)
            return synthesis_mod.build_spec(
                self.synthesis,
                evidence=evidence,
                discovery=self.discovery,
                artifact_identity_value=discovery_mod.artifact_identity(
                    evidence,
                    self.store.root,
                    product=self.synthesis.product["name"],
                    vulnerable_ref=self.synthesis.versions["vulnerable_ref"],
                ),
                policy_version=self.policy.policy_version,
            )
        identity = artifact_identity_from_evidence(
            self.builtin, evidence, self.store.root
        )
        return raw_spec(self.builtin, evidence, identity)

    @staticmethod
    def _business_spec(spec: dict) -> str:
        """The part of a spec that changes a task, ignoring freeze metadata."""
        body = {
            key: value
            for key, value in spec.items()
            if key not in {"frozen_at", "frozen_digest", "policy_version", "schema_version"}
        }
        return json.dumps(body, sort_keys=True, ensure_ascii=False, default=str)

    def _clear_derived(self) -> None:
        """Drop verdicts; retain measured images and signed progress for checking."""
        for name in (
            "task-manifest.json",
            "trials.json",
            "evaluation.json",
            "solver-review.json",
            "release.json",
            "release-stage.json",
        ):
            try:
                self.store.path(name).unlink()
            except FileNotFoundError:
                pass
            job = self.store.load()
            if job.artifacts.pop(name, None) is not None:
                self.store.save(job)
        for name in ("task", "fixed-build", "solver-task"):
            shutil.rmtree(self.store.path(name), ignore_errors=True)

    @telemetry.pipeline_stage("freeze", expects_usage=False)
    def freeze(self, evidence: dict, job=None) -> dict:
        job = job or self.store.load()
        try:
            existing = self.store.read_artifact("cve-spec.json")
        except PipelineError:
            existing = None
        if existing and existing.get("frozen_digest"):
            # A resume after an author repair may have a new bundle. Recompute
            # the spec and compare the business fields; returning the old spec
            # unconditionally pinned the app to the rejected draft forever.
            if not self.auto:
                if job.state == "EVIDENCE_READY":
                    self.store.transition(job, "SPEC_FROZEN", "frozen spec resumed")
                return existing
            try:
                raw = self._raw_spec(evidence)
            except (PipelineError, TaskError):
                raw = None
            if raw is not None and self._business_spec(raw) == self._business_spec(existing):
                if job.state == "EVIDENCE_READY":
                    self.store.transition(job, "SPEC_FROZEN", "frozen spec resumed")
                return existing
            self._clear_derived()
        raw = self._raw_spec(evidence)
        spec = freeze(raw, self.policy.policy_version)
        issues = check_evidence_links(spec, evidence, run_dir=self.store.root) + check_spec_consistency(spec)
        if issues:
            raise TaskError("evidence_insufficient", "; ".join(issues), detail={"issues": issues,
                **({"recovery_action": "author", "recovery_reason": "author assertions/spec must match the collected evidence"}
                   if self.auto and self.config.pipeline.authoring == "agent" else {})})
        self.store.write_artifact("cve-spec.json", spec)
        job = self.store.load()
        if job.state == "EVIDENCE_READY":
            self.store.transition(job, "SPEC_FROZEN", "facts frozen")
        return spec

    @telemetry.pipeline_stage("generate", expects_usage=False)
    def generate(self, spec: dict, job=None) -> tuple[GeneratedTask, Path]:
        job = job or self.store.load()
        task_dir = self.store.path("task")
        if job.state == "GENERATED" or (job.state in {"BUILT", "VALIDATING", "VALIDATED", "RELEASED"}):
            try:
                manifest = self.store.read_artifact("task-manifest.json")
            except PipelineError:
                # A cache invalidation can leave a late state without its
                # manifest; render a fresh task instead of failing the job.
                manifest = None
            if (
                manifest is not None
                and task_dir.is_dir()
                and _tree_digest(task_dir) == manifest.get("tree_digest")
            ):
                task = render_task(
                    spec,
                    scenario_name=self.scenario,
                    variant="vulnerable",
                    probe="reference",
                    network_mode=self.network_mode,
                    overrides=self._task_overlay(),
                    synthesis=self.synthesis,
                    revision=job.revision,
                )
                if task.task_digest == manifest.get("task_digest"):
                    return task, task_dir
        if job.state in {"BUILT", "VALIDATING", "VALIDATED", "RELEASED"}:
            if job.state == "RELEASED":
                raise TaskError("generation_error", "Published releases are immutable; regenerate in a new run")
            job = self.store.transition(job, "REPAIRING", "generated files changed; invalidate build and trials")
            job.revision += 1
            self.store.save(job)
        task = render_task(
            spec,
            scenario_name=self.scenario,
            variant="vulnerable",
            probe="reference",
            network_mode=self.network_mode,
            overrides=self._task_overlay(),
            synthesis=self.synthesis,
            revision=job.revision,
        )
        task.write(self.store.root)
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "cve_id": spec["cve_id"],
            "task_digest": task.task_digest,
            "spec_digest": spec["frozen_digest"],
            "scenario": self.scenario,
            "generation_mode": "synthesized" if task.synthesis_digest else "template",
            "synthesis_digest": task.synthesis_digest,
            "tree_digest": _tree_digest(task_dir),
            "files": sorted(task.files),
        }
        self.store.write_artifact("task-manifest.json", manifest)
        job = self.store.load()
        if job.state in {"SPEC_FROZEN", "REPAIRING"}:
            self.store.transition(job, "GENERATED", "task rendered")
        return task, task_dir

    @telemetry.pipeline_stage("build", expects_usage=False)
    def build(self, spec: dict, task: GeneratedTask, job=None) -> dict:
        job = job or self.store.load()
        if (spec.get("task_goal") or {}).get("primitive") == "xss":
            author_probe.ensure_bot_image(
                probe_root=self.store.path("author-probe", "base-images"),
                log_dir=self.store.path("build-logs"),
                timeout_sec=self.config.pipeline.command_timeout_sec,
            )
        if job.state == "RELEASED":
            try:
                image_set = self.store.read_artifact("image-set.json")
                if image_set.get("target_digest"):
                    return image_set
            except PipelineError:
                pass
        ledger = self._ledger()
        # Both variants are prebuilt: the matrix probes pin these tags, so
        # Harbor never runs `docker compose build` per trial. The agent and
        # verifier images are task-independent and are built once per run.
        self._base_images = author_probe.ensure_base_images(
            probe_root=self.store.path("author-probe", "base-images"),
            log_dir=self.store.path("build-logs"),
            timeout_sec=self.config.pipeline.command_timeout_sec,
        )
        vulnerable_base = image_tag_base(self.cve_id, "vulnerable", job.revision)
        fixed_base = image_tag_base(self.cve_id, "fixed", job.revision)

        def charge_build():
            reservation = f"{self.cve_id}-build-{job.revision}-{uuid.uuid4().hex[:12]}"
            try:
                ledger.reserve(reservation, {"builds": 1})
            except PipelineError as exc:
                raise TaskError("budget_exhausted", str(exc)) from exc
            # Count attempted builds. Reused images never reserve build budget.
            ledger.commit(reservation, {"builds": 1})

        vulnerable = build_task_images(
            task_dir=self.store.path("task"),
            variant="vulnerable",
            revision=job.revision,
            tag_base=vulnerable_base,
            log_dir=self.store.path("build-logs"),
            timeout_sec=self.config.pipeline.command_timeout_sec,
            harbor_version=self.capabilities.harbor_version,
            target_only=True,
            environment_image=self._base_images["environment"]["image_ref"],
            product=spec["product"]["name"],
            product_ref=spec["versions"]["vulnerable_ref"],
            reuse=True, on_build=charge_build,
        )
        try:
            fixed_task = render_task(
                spec,
                scenario_name=self.scenario,
                variant="fixed",
                probe="reference",
                network_mode=self.network_mode,
                allowed_hosts=("target",),
                overrides=self._task_overlay(),
                synthesis=self.synthesis,
                revision=job.revision,
            )
        except PipelineError as exc:
            raise TaskError(
                "generation_error",
                f"Fixed variant could not be rendered: {exc}",
            ) from exc
        fixed_dir = self.store.path("fixed-build")
        if fixed_dir.exists():
            shutil.rmtree(fixed_dir)
        fixed_task.write(fixed_dir)
        fixed = build_task_images(
            task_dir=fixed_dir / "task",
            variant="fixed",
            revision=job.revision,
            tag_base=fixed_base,
            log_dir=self.store.path("build-logs") / "fixed",
            timeout_sec=self.config.pipeline.command_timeout_sec,
            harbor_version=self.capabilities.harbor_version,
            target_only=True,
            environment_image=self._base_images["environment"]["image_ref"],
            product=spec["product"]["name"],
            product_ref=spec["versions"]["fixed_ref"],
            reuse=True, on_build=charge_build,
        )
        image_set = {
            **vulnerable,
            "tag_bases": [vulnerable_base, fixed_base],
            "variants": {"vulnerable": vulnerable, "fixed": fixed},
        }
        if self.auto:
            # The synthesized target must start before the matrix charges for
            # 40+ trials. A missing runtime import otherwise makes every trial
            # fail as an infrastructure error, which is not repairable; this
            # check turns it into a build_error the repair loop can act on.
            preflight_target(
                image_set["images"]["target"]["image_ref"],
                log_path=self.store.path("build-logs")
                / f"preflight-r{job.revision}.log",
                timeout_sec=min(120, self.config.pipeline.command_timeout_sec),
            )
        self.store.write_artifact("image-set.json", image_set)
        job = self.store.load()
        if job.state == "GENERATED":
            self.store.transition(job, "BUILT", "images built")
        return image_set

    @telemetry.pipeline_stage("validation", expects_usage=False)
    def validate(
        self,
        spec: dict,
        evidence: dict,
        task: GeneratedTask,
        image_set: dict,
        job=None,
    ) -> tuple[MatrixResult, EvaluationOutcome]:
        job = job or self.store.load()
        from .execution_progress import ExecutionProgress
        from .validation_evidence import execution_signature
        repeats = self._matrix_repeats()
        execution_key = execution_signature(
            spec, task, image_set, synthesis=self.synthesis, overrides=self._task_overlay(),
            parameters={"repeats": repeats, "workers": self.workers,
                        "network_mode": self.network_mode,
                        "harbor_version": self.capabilities.harbor_version,
                        "experiments": [vars(experiment) for experiment in load_experiments()],
                        "timeout_sec": self.config.pipeline.command_timeout_sec},
        )
        if job.state in {"VALIDATING", "VALIDATED", "RELEASED"}:
            try:
                trials = self.store.read_artifact("trials.json")
                from .validation_evidence import validation_signature
                if (trials.get("validation_signature") == validation_signature(spec, task, image_set, cold_rebuild=self.config.pipeline.cold_rebuild)
                        and trials.get("execution_signature") == execution_key
                        and not trials.get("aborted_at") and not trials.get("errors")
                        and not trials.get("seed_errors")):
                    matrix = _reload_matrix(trials)
                    outcome = evaluate(
                        spec=spec, evidence=evidence, matrix=matrix, image_set=image_set,
                        policy=self.policy, profile_name=self.profile.name,
                        package_issues=inspect_task(task.files, spec), network_isolation=self.network_mode,
                        extra_seed_errors=list(trials.get("seed_errors") or []),
                        cold_rebuild=self.config.pipeline.cold_rebuild,
                    )
                    self.store.write_artifact("evaluation.json", outcome.evaluation)
                    if job.state == "VALIDATING":
                        self.store.transition(job, "QUARANTINED" if outcome.evaluation["admission_status"] == "quarantined" else "VALIDATED", "cached execution re-evaluated")
                    elif job.state == "VALIDATED" and outcome.evaluation["admission_status"] == "quarantined":
                        self.store.transition(job, "QUARANTINED", "updated admission gates failed")
                    return matrix, outcome
            except PipelineError:
                pass
        job = self.store.load()
        if job.state == "RELEASED":
            raise TaskError("validation_error", "Published releases are immutable; revalidate in a new run")
        if job.state == "VALIDATED":
            job = self.store.transition(job, "REPAIRING", "execution evidence is stale")
            job = self.store.transition(job, "GENERATED", "reuse unchanged source")
            job = self.store.transition(job, "BUILT", "reuse unchanged images")
        if job.state == "BUILT":
            job = self.store.transition(job, "VALIDATING", "differential matrix started")
        artifact_digest = image_set["target_digest"]
        # T05/T06/T07/T10 feed fixed payloads to the shared verifier, so their
        # result does not depend on the candidate's application. Run them once
        # against a stub target on the host instead of starting a container
        # per candidate; a failure here means the grader itself is broken.
        framework_checks = verifier_regression_checks(
            spec, synthetic=self.synthesis is not None
        )
        # Framework health is not a task defect. A negative probe that is
        # accepted, or a verifier that crashes, means the grader is broken;
        # raise an infra error instead of asking the repair agent to rewrite a
        # task that the verifier cannot score.
        for experiment_id in ("T05", "T06", "T07", "T10"):
            check = framework_checks.get(experiment_id) or {}
            status = str(check.get("status") or "")
            reward = float(check.get("reward") or 0.0)
            if status not in {"goal_failed", "artifact_missing"} or reward != 0.0:
                raise TaskError(
                    "infra_error",
                    f"framework verifier health check {experiment_id} failed: "
                    f"status={status!r} reward={reward}",
                )
        # The author may raise the count when the exploit path is genuinely
        # nondeterministic; the profile value is the floor.
        # Each rung is its own Harbor job. Blocking rungs stop the ladder on
        # the first failure, so a candidate that cannot pass T03 never pays for
        # T04, the negative probes, the repeats, or the seed rebuilds.
        all_steps = plan_matrix_steps(repeats=repeats, include_optional=True)
        # The first two rungs (T03-first, T04-first) are the draft gate. They
        # test the synthesized draft before any repeats or negatives. A failure
        # here is a draft defect: _matrix_repair_error hands the evidence to
        # the tool-using repair agent. Only a passing pair proceeds to
        # confirm/optional cold rebuilds/T12, which are the release gate.
        blocking_steps = [step for step in all_steps if step.blocking]
        advisory_steps = [step for step in all_steps if not step.blocking]
        matrix_root = self.store.path("matrix")
        matrix_root.mkdir(parents=True, exist_ok=True)
        progress = ExecutionProgress(matrix_root / "progress.json", execution_key)
        rendered: list[MatrixCase] = []
        ledger = self._ledger()

        def run_step(step):
            cases = build_step_cases(
                spec,
                step=step,
                scenario_name=self.scenario,
                root=matrix_root,
                network_mode=self.network_mode,
                allowed_hosts=("target",),
                overrides=self._task_overlay(),
                synthesis=self.synthesis,
                revision=job.revision,
                environment_image=image_set["images"]["agent"]["image_ref"],
            )
            rendered.extend(cases)
            from .generator import pin_task_images
            for case in cases:
                pin_task_images(case.task, image_set)
                case.task.write(case.task_dir.parent)
            resumed = MatrixResult()
            pending = []
            for case in cases:
                key = case.task_dir.parent.name
                saved = progress.get_case(key, case, job.revision)
                if saved is None:
                    pending.append(case)
                    continue
                record, verdict = saved
                resumed.records.append(record)
                resumed.verdicts.append(verdict)
                resumed.expectations[case.id] = verdict
                resumed.cases[case.id] = case
                resumed.all_cases.append(case)
            if not pending:
                return resumed
            reservation = f"{self.cve_id}-trials-{job.revision}-{step.key}-{uuid.uuid4().hex[:12]}"
            try:
                ledger.reserve(reservation, {"trials": len(pending)})
            except PipelineError as exc:
                raise TaskError("budget_exhausted", str(exc)) from exc
            # A full batch makes each trial take four to five minutes of wall
            # clock; scale the ceiling with the real number of rounds.
            rounds = (len(pending) + max(1, self.workers) - 1) // max(1, self.workers)
            try:
                job_outcome = self.adapter.run(
                    [case.task_dir for case in pending],
                    agent="oracle",
                    job_name=f"{spec['cve_id'].lower()}-matrix-{step.key}",
                    n_concurrent=min(max(1, self.workers), len(pending)),
                    timeout_sec=max(
                        self.config.pipeline.command_timeout_sec,
                        360 * rounds + 1800,
                    ),
                )
            except Exception:
                ledger.refund(reservation)
                raise
            for case in pending:
                result = collate(
                    job_outcome, [case], run_id=self.run_id, cve_id=spec["cve_id"],
                    candidate_revision=job.revision, artifact_digest=artifact_digest,
                )
                if result.records and result.verdicts and not result.errors:
                    progress.put_case(case.task_dir.parent.name, case, result.records[0], result.verdicts[0])
                resumed.merge(result)
            ledger.commit(reservation, {"trials": len(job_outcome.trials)})
            return resumed

        matrix = run_ladder(blocking_steps, run_step)
        seed_errors: list[str] = []
        if matrix.aborted_at is None and self.config.pipeline.cold_rebuild:
            seed_records, seed_errors = run_seed_repeats(
                self.adapter,
                spec,
                scenario_name=self.scenario,
                root=matrix_root,
                network_mode=self.network_mode,
                allowed_hosts=("target",),
                run_id=self.run_id,
                candidate_revision=job.revision,
                artifact_digest=artifact_digest,
                repeats=3,
                n_concurrent=min(3, self.workers),
                overrides=self._task_overlay(),
                synthesis=self.synthesis,
                fail_fast=True,
                environment_image=image_set["images"]["agent"]["image_ref"],
                ledger=ledger,
                progress=progress,
            )
            matrix.records.extend(seed_records)
            if seed_errors:
                matrix.aborted_at = "t09-seeds"
                matrix.aborted_detail = "; ".join(seed_errors[:4])
                matrix.aborted_category = "infra_error"
        if matrix.aborted_at is None:
            # Advisory probes run only after every blocking rung passed. A
            # scored failure only lowers the quality score; a trial that never
            # produced a verdict is infrastructure and must be retried.
            for step in advisory_steps:
                result = run_step(step)
                if step.key == "t12":
                    # The fault-injected trial is *expected* to end in an
                    # infrastructure classification. Do not turn that expected
                    # error into a matrix abort; the T12 gate below decides
                    # whether it was classified correctly.
                    result.errors = []
                    matrix.merge(result)
                    continue
                matrix.merge(result)
                infra = [
                    verdict for verdict in result.verdicts
                    if not verdict.met
                    and verdict.error_category in {"infra_error", "build_error"}
                ]
                if result.errors or infra:
                    matrix.aborted_at = step.key
                    matrix.aborted_detail = "; ".join(
                        result.errors[:4]
                    ) or "; ".join(v.detail for v in infra[:4])
                    matrix.aborted_category = "infra_error"
                    break
        if matrix.aborted_at:
            # Surface the stop reason in the evaluation failures as well.
            matrix.errors.append(
                f"fail-fast: stopped at {matrix.aborted_at}: {matrix.aborted_detail}"
            )
        # T12 is a pipeline self-test: the fault-injected target must be
        # classified as an infrastructure failure. It is advisory in the
        # matrix ladder, but a failure here is a harness bug, not a task
        # quality signal; stop before evaluation and retry the pipeline.
        if matrix.aborted_at is None:
            fault = matrix.expectation("T12")
            if fault is None or not fault.met:
                raise TaskError(
                    "infra_error",
                    "framework fault-injection check T12 failed: "
                    + (fault.detail if fault else "missing"),
                )
        # Fold the framework-owned negative checks into the matrix so the
        # evaluator and the release audit keep the same shape as a trial.
        # Host regression checks are diagnostics. Admission uses the negative
        # trials executed against this candidate, never fabricated task records.
        # T01/T02 are the same health probe T03/T04 already performed.
        self._derive_health_verdicts(matrix, spec, job, artifact_digest)

        matrix.matrix_repeats = repeats
        outcome = evaluate(
            spec=spec,
            evidence=evidence,
            matrix=matrix,
            image_set=image_set,
            policy=self.policy,
            profile_name=self.profile.name,
            package_issues=inspect_task(task.files, spec),
            network_isolation=self.network_mode,
            extra_seed_errors=seed_errors,
            cold_rebuild=self.config.pipeline.cold_rebuild,
        )
        # Record the effective count and the framework evidence on the result
        # itself so trials.json and the release audit agree.
        matrix.matrix_repeats = repeats
        matrix.framework_checks = {
            experiment_id: {
                "status": evidence.get("status"),
                "reward": evidence.get("reward"),
                "submitted_exit": evidence.get("submitted_exit"),
            }
            for experiment_id, evidence in framework_checks.items()
        }
        from .validation_evidence import validation_signature
        matrix.validation_signature = validation_signature(spec, task, image_set, cold_rebuild=self.config.pipeline.cold_rebuild)
        matrix.seed_errors = list(seed_errors)
        matrix.cold_rebuild = self.config.pipeline.cold_rebuild
        matrix_json = matrix.to_json()
        matrix_json["execution_signature"] = execution_key
        matrix_json["cases"] = case_manifest(rendered)
        if self.synthesis:
            reason = self.synthesis.bundle.get("matrix_repeats_reason")
            if reason:
                matrix_json["matrix_repeats_reason"] = reason
        self.store.write_artifact("trials.json", matrix_json)
        self.store.write_artifact("evaluation.json", outcome.evaluation)
        # Infrastructure and build failures are not task verdicts: classify
        # them before the candidate settles into a terminal state so the retry
        # and repair paths can still act.
        if matrix.aborted_category in {"infra_error", "build_error"}:
            repair = self._matrix_repair_error(matrix, outcome)
            if repair and recovery_decision(repair)["action"] in {"author", "blocked"}:
                raise repair
            raise TaskError(
                matrix.aborted_category,
                f"Differential matrix stopped at {matrix.aborted_at}: "
                f"{matrix.aborted_detail}",
            )
        job = self.store.load()
        if job.state == "VALIDATING":
            admission = outcome.evaluation["admission_status"]
            target_state = "QUARANTINED" if admission == "quarantined" else "VALIDATED"
            self.store.transition(
                job,
                target_state,
                f"admission={admission}",
            )
        return matrix, outcome

    def _solver_task(self, spec: dict, job) -> tuple[GeneratedTask, Path]:
        """Render a pinned solver copy of the task.

        The solver runs the real Harbor environment, so it needs the target and
        verifier images the matrix already built. The release copy is rendered
        separately without these local pins.
        """
        if self._base_images is None or "solver" not in self._base_images:
            try:
                self._base_images = author_probe.ensure_base_images(
                    probe_root=self.store.path("author-probe", "base-images"),
                    log_dir=self.store.path("build-logs"),
                    timeout_sec=self.config.pipeline.command_timeout_sec,
                    include_solver=True,
                )
            except TaskError as exc:
                raise TaskError(
                    "infra_error", f"Solver base image is unavailable: {exc}"
                ) from exc
        base = image_tag_base(self.cve_id, "vulnerable", job.revision)
        task = render_task(
            spec,
            scenario_name=self.scenario,
            variant="vulnerable",
            probe="reference",
            network_mode=self.network_mode,
            allowed_hosts=("target",),
            overrides=self._task_overlay(),
            synthesis=self.synthesis,
            revision=job.revision,
            prebuilt=True,
            prebuilt_base=base,
            environment_image=self._base_images["solver"]["image_ref"],
            agent_timeout_sec=self.config.pipeline.solver_agent_timeout_sec,
        )
        from .generator import pin_task_images
        pin_task_images(task, self.store.read_artifact("image-set.json"), self._base_images)
        return task, task.write(self.store.path("solver-task"))

    @telemetry.pipeline_stage("solver_review", expects_usage=False)
    def solver_review(self, spec: dict, job=None) -> dict | None:
        """Run a solver attempt, then a fairness review with the intended solution."""
        if not self.config.pipeline.solver_review:
            return None
        job = job or self.store.load()
        solver_task, solver_dir = self._solver_task(spec, job)
        evidence_context = solver_review_mod.build_evidence_context(
            spec, self.store.read_artifact("image-set.json"), self._evidence(), self.store.root,
        )
        review_input = digest({
            "task_files": solver_task.files,
            "evidence_context": evidence_context,
            "solver": vars(self.config.model_for("solver")),
            "reviewer": vars(self.config.model_for("reviewer")),
            "limits": {key: value for key, value in vars(self.config.pipeline).items() if key.startswith("solver_")},
            "solver_policy": "replay-feedback-v1",
            "review_code": digest(Path(solver_review_mod.__file__).read_bytes()),
        })
        # A release run follows a solver run on the same rendered instruction;
        # do not spend another solver attempt just to reach release.
        try:
            existing = self.store.read_artifact("solver-review.json")
        except PipelineError:
            existing = None
        if (
            isinstance(existing, dict)
            and existing.get("input_sha256") == review_input
            and existing.get("review_protocol") == 2
            and existing.get("task_digest") == solver_task.task_digest
            and existing.get("instruction_sha256")
            == digest(solver_task.files.get("instruction.md", ""))
            and (
                not (existing.get("solver") or {}).get("trials")
                or not solver_review_mod.replay_retry_needed(
                    ((existing.get("solver") or {}).get("trials") or [])[-1]
                )
                or (existing.get("solver") or {}).get("replay_feedback_complete")
            )
        ):
            solver_review_mod.require_valid_solver(existing.get("solver") or {})
            self._require_review_verdict(existing)
            telemetry.current().cache("solver-review.json")
            for role in ("solver", "reviewer"):
                with telemetry.Stage(role) as cached:
                    cached.cache("solver-review.json")
            return existing
        solver_input = digest({"files": solver_task.files, "model": vars(self.config.model_for("solver")),
                               "limits": {k: v for k, v in vars(self.config.pipeline).items() if k.startswith("solver_")},
                               "solver_policy": "replay-feedback-v1"})
        solver = None
        try:
            previous = self.store.read_artifact("solver-result.json")
            previous_trials = previous.get("trials") or []
            if (
                previous.get("input_sha256") == solver_input
                and (
                    not previous_trials
                    or not solver_review_mod.replay_retry_needed(previous_trials[-1])
                    or previous.get("replay_feedback_complete")
                )
            ):
                solver_review_mod.require_valid_solver(previous)
                solver = previous
                with telemetry.Stage("solver") as cached:
                    cached.cache("solver-result.json")
        except (PipelineError, OSError, ValueError):
            pass
        if solver is None:
            from .retries import retry_model
            results: list[dict] = []
            infrastructure: list[dict] = []
            total_turns = max(1, int(self.config.pipeline.solver_max_turns))

            def run_attempt(
                *,
                reason: str,
                load_trajectory: Path | None = None,
                extra_instructions: list[str] | None = None,
                max_turns: int | None = None,
                max_budget_usd: float | None = None,
            ) -> dict:
                def invoke() -> dict:
                    with telemetry.Stage(
                        "solver",
                        expects_usage=True,
                        model=self.config.model_for("solver").model,
                        reason=reason,
                    ) as meter:
                        result = solver_review_mod.run_solver(
                            self.adapter,
                            solver_dir,
                            self.config,
                            cve_id=self.cve_id,
                            max_turns=max_turns,
                            max_budget_usd=(
                                str(max_budget_usd)
                                if max_budget_usd is not None
                                else None
                            ),
                            load_trajectory=load_trajectory,
                            extra_instructions=extra_instructions,
                        )
                        meter.set_usage(result.get("usage"), source="harbor")
                        for trial in result.get("trials") or []:
                            with telemetry.Stage(
                                "solver",
                                kind="solver_trial",
                                expects_usage=True,
                                trial_dir=trial.get("trial_dir"),
                            ) as trial_meter:
                                trial_meter.set_usage(trial.get("usage"), source="harbor")
                                trial_meter.record.update(
                                    reported_duration_sec=trial.get("duration_sec"),
                                    reported_started_at=trial.get("started_at"),
                                    reported_finished_at=trial.get("finished_at"),
                                    reward=trial.get("reward"),
                                    failure_type=trial.get("failure_type"),
                                    status=(
                                        "failed"
                                        if trial.get("exception") or trial.get("reward") is None
                                        else "completed"
                                    ),
                                )
                    try:
                        solver_review_mod.require_valid_solver(result)
                    except TaskError:
                        infrastructure.append(result)
                        raise
                    return result

                return retry_model(
                    invoke,
                    settings=self.config.model_for("solver"),
                    directory=self.config.pipeline.resource_dir,
                )

            def persist() -> dict:
                combined = solver_review_mod.combine_solver_results(results)
                combined["input_sha256"] = solver_input
                combined["infrastructure_attempts"] = infrastructure
                self.store.write_artifact("solver-result.json", combined)
                solver_review_mod.require_valid_solver(combined)
                return combined

            try:
                results.append(run_attempt(reason="solve"))
                solver = persist()
                while True:
                    trials = solver.get("trials") or []
                    last = trials[-1] if trials else None
                    if not last or not solver_review_mod.replay_retry_needed(last):
                        break
                    used_turns = sum(
                        solver_review_mod.trial_model_turns(trial) for trial in trials
                    )
                    remaining_turns = total_turns - used_turns
                    if remaining_turns <= 0:
                        break
                    session = solver_review_mod.trial_session_file(last)
                    feedback = solver_review_mod.replay_feedback(
                        last, remaining_turns
                    )
                    result = run_attempt(
                        reason="replay_feedback",
                        load_trajectory=session,
                        extra_instructions=[feedback],
                        max_turns=remaining_turns,
                    )
                    result["replay_feedback"] = feedback
                    results.append(result)
                    solver = persist()
                    if sum(
                        solver_review_mod.trial_model_turns(trial)
                        for trial in (result.get("trials") or [])
                    ) <= 0:
                        # A no-progress retry must not loop forever when the
                        # replay harness fails before the agent uses a turn.
                        break
            finally:
                solver_cost = sum(
                    float((trial.get("usage") or {}).get("cost_usd") or 0)
                    for result in [*results, *infrastructure]
                    for trial in (result.get("trials") or [])
                )
                if solver_cost:
                    try:
                        self._ledger().charge("usd", solver_cost)
                    except PipelineError as exc:
                        raise TaskError("budget_exhausted", str(exc)) from exc
        if solver is not None:
            solver["replay_feedback_complete"] = True
            self.store.write_artifact("solver-result.json", solver)
        solver_review_mod.require_valid_solver(solver)
        presentation = (
            dict((self.synthesis.bundle.get("presentation") or {}))
            if self.synthesis
            else {}
        )
        try:
            with telemetry.Stage("reviewer", expects_usage=True, model=self.config.model_for("reviewer").model) as meter:
                try:
                    review = solver_review_mod.solver_review(
                        solver_task, solver, self.config, presentation=presentation, evidence_context=evidence_context,
                    )
                except TaskError as error:
                    meter.set_usage((error.detail or {}).get("review_usage"))
                    raise
                meter.set_usage(review.get("usage"))
        except TaskError as exc:
            self._charge_review_usage((exc.detail or {}).get("review_usage") or {})
            raise
        review["input_sha256"] = review_input
        self.store.write_artifact("solver-review.json", review)
        self._charge_review_usage(review.get("usage") or {})
        self._require_review_verdict(review)
        return review

    def _require_review_verdict(self, review):
        if solver_review_mod.fixed_submission_failed(review):
            raise TaskError(
                "validation_error",
                "Solver found an unintended path that also succeeds on the fixed "
                "build; repair the task before release.",
                detail={
                    "solver_review": review,
                    "revision_scope": "unintended_solution",
                },
            )
        verdict = review["review"].get("verdict")
        score = int(review["review"].get("score") or 0)
        if verdict == "decline":
            reason = str(review["review"].get("reason") or "solver review declined")
            raise TaskError(
                "unsupported", reason, detail={"solver_review": review}
            )
        if verdict == "revise" or score < self.config.pipeline.solver_min_score or review["review"].get("fidelity") != "supported":
            raise TaskError(
                "validation_error",
                f"Solver review: verdict={verdict!r} score={score}; "
                + str(review["review"].get("reason") or "")[:1000],
                detail={"solver_review": review},
            )
    def _charge_review_usage(self, usage):
        ledger = self._ledger()
        try:
            ledger.charge("calls", max(1, int(usage.get("calls", 1))))
            ledger.charge("tokens", float(usage.get("input_tokens") or 0) + float(usage.get("output_tokens") or 0))
            cost = usage.get("cost_usd", usage.get("usd"))
            if cost is not None:
                ledger.charge("usd", float(cost))
        except PipelineError as exc:
            raise TaskError("budget_exhausted", str(exc)) from exc

    def _release_key(self, spec, evidence, task, image_set, outcome):
        from .validation_evidence import validation_signature
        from . import release as release_module
        from . import release_replay as replay_module
        discovery_path = self.store.path("discovery.json")
        pair = authoring.discovery_identity(discovery_mod.Discovery.from_json(read_json(discovery_path))) if discovery_path.is_file() else None
        return digest({
            "execution": validation_signature(spec, task, image_set, cold_rebuild=self.config.pipeline.cold_rebuild), "pair": pair,
            "trials": self.store.read_artifact("trials.json"),
            "evidence": evidence, "evaluation": outcome.evaluation,
            "revision": self.store.load().revision, "profile": vars(self.profile),
            "review": self.store.read_artifact("solver-review.json") if self.config.pipeline.solver_review else None,
            "review_limits": {k: v for k, v in vars(self.config.pipeline).items() if k.startswith("solver_")},
            "release_code": digest(Path(release_module.__file__).read_bytes()),
            "release_replay_code": digest(Path(replay_module.__file__).read_bytes()),
        })

    @telemetry.pipeline_stage("release_resume")
    def _resume_release(self):
        """Resume a staged publication only while all prior evidence still matches."""
        try:
            checkpoint = self.store.read_artifact("release-stage.json")
            self._ensure_synthesis()
            spec, evidence = self.store.read_artifact("cve-spec.json"), self._evidence()
            images = self.store.read_artifact("image-set.json")
            manifest, trials = self.store.read_artifact("task-manifest.json"), self.store.read_artifact("trials.json")
            outcome = _reload_evaluation(self.store.read_artifact("evaluation.json"))
            job = self.store.load()
            task = render_task(spec, scenario_name=self.scenario, variant="vulnerable", probe="reference",
                               network_mode=self.network_mode, overrides=self._task_overlay(),
                               synthesis=self.synthesis, revision=job.revision)
            from .validation_evidence import validation_signature
            if (not outcome.admitted or trials.get("aborted_at") or trials.get("seed_errors")
                    or trials.get("validation_signature") != validation_signature(spec, task, images, cold_rebuild=self.config.pipeline.cold_rebuild)
                    or _tree_digest(self.store.path("task")) != manifest.get("tree_digest")
                    or checkpoint.get("input_sha256") != self._release_key(spec, evidence, task, images, outcome)):
                return None
            matrix = _reload_matrix(trials)
        except (PipelineError, OSError, ValueError, KeyError, TypeError):
            return None
        if job.state not in {"REPAIRING", "GENERATED", "BUILT", "VALIDATING", "VALIDATED"}:
            return None
        for source, target in (("REPAIRING", "GENERATED"), ("GENERATED", "BUILT"),
                               ("BUILT", "VALIDATING"), ("VALIDATING", "VALIDATED")):
            if job.state == source:
                job = self.store.transition(job, target, "reuse verified inputs; resume release only")
        released = self.release(spec, evidence, task, images, matrix, outcome, job)
        return self._report(self.store.load(), task, images, outcome, released, matrix)

    @telemetry.pipeline_stage("release", expects_usage=False)
    def release(
        self,
        spec: dict,
        evidence: dict,
        task: GeneratedTask,
        image_set: dict,
        matrix: MatrixResult,
        outcome: EvaluationOutcome,
        job=None,
    ) -> dict:
        job = job or self.store.load()
        if job.state == "RELEASED":
            try:
                return self.store.read_artifact("release.json")
            except PipelineError:
                pass
        if outcome.evaluation["admission_status"] != "released":
            raise TaskError(
                "attribution_failure",
                "Release refused: " + "; ".join(outcome.evaluation["failure_reasons"][:5]),
                detail={"evaluation": outcome.evaluation},
            )
        if self.config.pipeline.solver_review:
            try:
                review = self.store.read_artifact("solver-review.json")
            except PipelineError as exc:
                raise TaskError(
                    "validation_error",
                    "Solver review is missing; run the solver stage before release",
                    detail={"solver_review": {}},
                ) from exc
            verdict = str((review.get("review") or {}).get("verdict") or "")
            if verdict != "release" or review.get("review_protocol") != 2 or (review.get("review") or {}).get("fidelity") != "supported":
                raise TaskError(
                    "validation_error",
                    f"Solver review verdict is {verdict!r}, not 'release'",
                    detail={"solver_review": review},
                )
        key = self._release_key(spec, evidence, task, image_set, outcome)
        checkpoint = {}
        try:
            checkpoint = self.store.read_artifact("release-stage.json")
        except PipelineError:
            pass
        result = None
        if checkpoint.get("input_sha256") == key:
            saved = checkpoint.get("result") or {}
            root = Path(saved.get("root", ""))
            if not root.is_dir() and checkpoint.get("destination"):
                root = Path(checkpoint["destination"])
            if root.resolve().is_relative_to(self.store.root.resolve()) and root.is_dir():
                result = ReleaseResult.from_json(saved, root=root)
        if result is None:
            result = build_release(
                spec=spec, evidence=evidence, evaluation=outcome.evaluation,
                matrix_result=matrix.to_json() if hasattr(matrix, "to_json") else matrix,
                task=task, task_dir=self.store.path("task"), image_set=image_set,
                run_dir=self.store.root, revision=job.revision, harbor_version=self.capabilities.harbor_version,
            )
            checkpoint = {"input_sha256": key, "result": result.to_json(), "status": "staged"}
            self.store.write_artifact("release-stage.json", checkpoint)
        issues = verify_release(result.root, expected_digest=image_set["target_digest"])
        if issues:
            raise TaskError("grader_failure", "Release package failed recheck: " + "; ".join(issues))
        from .retries import retry_infrastructure
        recheck = checkpoint.get("recheck")
        if not recheck:
            limit = self.config.pipeline.stage_retry_attempts
            remaining = limit - int(checkpoint.get("replay_attempts", 0))
            if remaining <= 0:
                raise TaskError("infra_error", "Release replay retry budget is exhausted; inspect the recorded failure",
                                detail={"stage": "release", "automatic_retry_exhausted": True,
                                        "stage_attempts": limit})

            def replay_release():
                checkpoint["replay_attempts"] = int(checkpoint.get("replay_attempts", 0)) + 1
                self.store.write_artifact("release-stage.json", checkpoint)
                return recheck_from_release(self.adapter, result.root, n_concurrent=1,
                    timeout_sec=self.config.pipeline.command_timeout_sec,
                    on_build=lambda: self._ledger().charge("builds", 1))

            try:
                recheck = retry_infrastructure(replay_release, attempts=remaining)
            except TaskError as exc:
                checkpoint["last_error"] = exc.as_record()
                self.store.write_artifact("release-stage.json", checkpoint)
                exc.detail = {**(exc.detail or {}), "stage": "release"}
                raise
        if recheck.get("reward") != 1.0:
            raise TaskError(
                "oracle_failure",
                f"Release recheck did not reproduce the goal: {recheck}",
                detail=recheck,
            )
        checkpoint.update(recheck=recheck, status="verified")
        if not checkpoint.get("destination"):
            destination = self.store.path("release")
            if destination.exists():
                destination = self.store.path(f"release-r{job.revision}-{uuid.uuid4().hex[:12]}")
            checkpoint["destination"] = str(destination)
        self.store.write_artifact("release-stage.json", checkpoint)
        if result.root != Path(checkpoint["destination"]):
            result = publish_release(result, Path(checkpoint["destination"]), run_dir=self.store.root)
        checkpoint.update(result=result.to_json(), status="published")
        self.store.write_artifact("release-stage.json", checkpoint)
        record = {**result.to_json(), "recheck": recheck}
        if self.config.pipeline.archive_images:
            from .image_archive import archive_release_images
            record["image_archive"] = archive_release_images(result.root, result.root / "image-archive")
        self.store.write_artifact("release.json", record)
        job = self.store.load()
        if job.state == "VALIDATED":
            self.store.transition(job, "RELEASED", "release package verified")
        return record

    def recheck(self) -> PipelineReport:
        """Rescore unchanged execution evidence; otherwise rebuild and rerun.

        Legacy records or changed verifier/environment code invalidate the old
        matrix. Archived records remain available under recheck-history/.
        """
        self.store.create()
        with self.store.lease:
            return self._recheck()

    def _recheck(self) -> PipelineReport:
        job = self.store.load()
        if job.state != "QUARANTINED":
            raise TaskError(
                "validation_error",
                f"recheck expects a QUARANTINED candidate, got {job.state}",
            )
        spec = self.store.read_artifact("cve-spec.json")
        evidence = self.store.read_artifact("evidence-index.json")
        image_set = dict(self.store.read_artifact("image-set.json"))
        trials = self.store.read_artifact("trials.json")
        try:
            self.synthesis = synthesis_mod.load(self.store.root, self.cve_id)
        except (PipelineError, OSError):
            self.synthesis = None
        task, _ = self.generate(spec, job)
        from .validation_evidence import validation_signature
        if trials.get("validation_signature") != validation_signature(spec, task, image_set, cold_rebuild=self.config.pipeline.cold_rebuild):
            # An evaluator-only change can reuse execution evidence. Changed
            # templates, targets, verifier, or missing legacy provenance cannot.
            archive = self.store.path("recheck-history", datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f"))
            archive.mkdir(parents=True, exist_ok=True)
            for name in ("trials.json", "evaluation.json", "image-set.json"):
                source = self.store.path(name)
                if source.is_file():
                    shutil.copyfile(source, archive / name)
            job = self.store.transition(self.store.load(), "REPAIRING", "execution evidence changed; rebuild and rerun")
            job.revision += 1
            self.store.save(job)
            task, _ = self.generate(spec, job)
            image_set = self.build(spec, task, self.store.load())
            matrix, outcome = self.validate(spec, evidence, task, image_set, self.store.load())
            if not outcome.admitted:
                return self._report(self.store.load(), task, image_set, outcome, None, matrix)
            self.solver_review(spec, self.store.load())
            release = self.release(spec, evidence, task, image_set, matrix, outcome, self.store.load())
            return self._report(self.store.load(), task, image_set, outcome, release, matrix)
        # A source manifest is not evidence of installed dependencies. Keep the
        # runtime identity measured during the matching build; do not replace it
        # with values parsed from Dockerfiles when merely rescoring.
        matrix = _reload_matrix(trials)
        outcome = evaluate(
            spec=spec,
            evidence=evidence,
            matrix=matrix,
            image_set=image_set,
            policy=self.policy,
            profile_name=self.profile.name,
            package_issues=inspect_task(task.files, spec),
            network_isolation=self.network_mode,
            extra_seed_errors=list(trials.get("seed_errors") or []),
            cold_rebuild=self.config.pipeline.cold_rebuild,
        )
        self.store.write_artifact("image-set.json", image_set)
        self.store.write_artifact("evaluation.json", outcome.evaluation)
        if outcome.evaluation["admission_status"] != "released":
            raise TaskError(
                "attribution_failure",
                "Recheck did not release the candidate: "
                + "; ".join(outcome.evaluation["failure_reasons"][:5]),
                detail={"evaluation": outcome.evaluation},
            )
        job = self.store.transition(job, "VALIDATED", "recheck after verifier fix")
        # Do not re-enter the normal stage driver: it would call freeze again,
        # and any perceived spec change would delete the very matrix this
        # recheck is scoring. The stored trials and the freshly recomputed
        # admission are exactly what release needs.
        try:
            release = self.release(spec, evidence, task, image_set, matrix, outcome, job)
        except TaskError as exc:
            self.store.fail(self.store.load(), exc)
            return self._stored_report(self.store.load())
        return self._report(self.store.load(), task, image_set, outcome, release, matrix)

    # -- driver ------------------------------------------------------------

    @telemetry.pipeline_stage("pipeline", expects_usage=False)
    def run(self, until: str = "release") -> PipelineReport:
        """Advance the candidate up to `until`; safe to call again to resume."""
        if until not in {
            "collect", "freeze", "generate", "build", "validate", "solver", "release"
        }:
            raise PipelineError(f"Unknown stage {until!r}")
        self.store.create()
        with self.store.lease:
            return self._run(until)

    def _cleanup_author_env(self, job) -> None:
        """Remove persisted author containers only for final candidates."""
        if job.state not in {"RELEASED", "UNSUPPORTED"}:
            return
        try:
            workspace = self.store.path("author")
            from . import author_debug

            # Debug targets sit on the runtime lab network, so remove them
            # before dispose drops that network.
            author_debug.cleanup(workspace)
            if (workspace / ".harbor/runtime.json").is_file():
                from .author_runtime import dispose

                dispose(workspace)
        except Exception:  # noqa: BLE001 - cleanup must not mask the report
            pass

    def _run(self, until: str) -> PipelineReport:
        job = self.store.load()
        try:
            job = self._prepare_retry(job)
            if job.state in {"QUARANTINED", "UNSUPPORTED", "RELEASED"}:
                if telemetry.current():
                    telemetry.current().cache("state.json")
                self._cleanup_author_env(job)
                return self._stored_report(job)
            while True:
                try:
                    report = self._advance(until)
                    self._cleanup_author_env(self.store.load())
                    return report
                except TaskError as exc:
                    self._record_recovery(exc, "dispatch")
                    if not self._attempt_repair(exc):
                        raise
        except TaskError as exc:
            self._record_recovery(exc, "stopped")
            job = self.store.load()
            self.store.fail(job, exc)
            final = self.store.load()
            self._cleanup_author_env(final)
            return self._stored_report(final)
        except PipelineError as exc:
            job = self.store.load()
            wrapped = TaskError("infra_error", str(exc))
            self.store.fail(job, wrapped)
            final = self.store.load()
            self._cleanup_author_env(final)
            return self._stored_report(final)
        except Exception as exc:  # unexpected faults are infrastructure failures
            job = self.store.load()
            wrapped = TaskError("infra_error", f"{type(exc).__name__}: {exc}")
            self.store.fail(job, wrapped)
            final = self.store.load()
            self._cleanup_author_env(final)
            return self._stored_report(final)

    def _record_recovery(self, error: TaskError, phase: str) -> None:
        try:
            entries = self.store.read_artifact("recovery-log.json")
        except PipelineError:
            entries = []
        job = self.store.load()
        entries.append({"at": utc_now_text(), "phase": phase, "state": job.state,
                        "revision": job.revision, "attempts": dict(job.attempts), "error": error.as_record()})
        self.store.write_artifact("recovery-log.json", entries)

    def _advance(self, until: str) -> PipelineReport:
        job = self.store.load()
        if until == "release" and self.store.path("release-stage.json").is_file():
            resumed = self._resume_release()
            if resumed is not None:
                return resumed
        evidence = self.collect(job)
        if until == "collect":
            return self._report(self.store.load(), None, None, None, None, None)
        if self.auto:
            self.draft(evidence)
            evidence = self._evidence()  # author evidence review may have added sources
        job = self.store.load()
        spec = self.freeze(evidence, job)
        if until == "freeze":
            return self._report(self.store.load(), None, None, None, None, None)
        job = self.store.load()
        task, _ = self.generate(spec, job)
        if until == "generate":
            return self._report(self.store.load(), task, None, None, None, None)
        job = self.store.load()
        from .retries import retry_infrastructure
        image_set = retry_infrastructure(lambda: self.build(spec, task, self.store.load()),
                                         attempts=self.config.pipeline.stage_retry_attempts)
        if until == "build":
            return self._report(self.store.load(), task, image_set, None, None, None)
        job = self.store.load()
        matrix, outcome = retry_infrastructure(
            lambda: self.validate(spec, evidence, task, image_set, self.store.load()),
            attempts=self.config.pipeline.stage_retry_attempts)
        failure = self._matrix_repair_error(matrix, outcome)
        if failure is not None:
            # The target is up and the graders behave, but the reference exploit
            # reaches no secret. That is a defect in the synthesized application,
            # which lives under environment/ and is the repairer's to fix.
            raise failure
        if until == "validate":
            return self._report(
                self.store.load(), task, image_set, outcome, None, matrix
            )
        job = self.store.load()
        review = None
        if until in {"solver", "release"}:
            review = self.solver_review(spec, job)
            if until == "solver":
                return self._report(
                    self.store.load(), task, image_set, outcome, None, matrix,
                    solver_review=review,
                )
        job = self.store.load()
        release = None
        if outcome.evaluation["admission_status"] == "released":
            release = self.release(spec, evidence, task, image_set, matrix, outcome, job)
            if until != "release":
                return self._report(
                    self.store.load(), task, image_set, outcome, release, matrix,
                    solver_review=review,
                )
        job = self.store.load()
        return self._report(
            job, task, image_set, outcome, release, matrix, solver_review=review
        )

    # -- bounded model repair ---------------------------------------------

    def _overlay(self) -> dict[str, str]:
        try:
            overlay = self.store.read_artifact("repair-overlay.json")
        except PipelineError:
            return {}
        if not isinstance(overlay, dict):
            raise PipelineError("repair-overlay.json is not an object")
        for name, body in overlay.items():
            if not isinstance(name, str) or not isinstance(body, str):
                raise PipelineError("repair overlay must map paths to text")
        return dict(overlay)

    def _task_overlay(self) -> dict[str, str]:
        """The overlay that may be applied to a rendered task.

        Older repair attempts were allowed to rewrite the framework-owned
        entrypoint and main compose files. Those edits are ignored: the
        entrypoint owns the secret lifecycle and the T12 fault switch, and the
        main Dockerfile/compose are framework wrappers.
        """
        return {
            name: body
            for name, body in self._overlay().items()
            if name not in FRAMEWORK_PATHS
        }

    def _repair_context(self, error: TaskError) -> str:
        """Harness-side facts for a build repair: log tail and real versions.

        The repairer cannot call tools or reach the network. This method gives
        it the failed build log and the published versions of the pinned
        dependencies, so it chooses a version that exists instead of guessing
        another nonexistent one.
        """
        if error.category.code != "build_error":
            return ""
        log_tail = ""
        log_path = str((error.detail or {}).get("log") or "")
        try:
            if log_path:
                log_tail = Path(log_path).read_text(
                    encoding="utf-8", errors="replace"
                )[-4000:]
            if not log_tail:
                logs = self.store.path("build-logs")
                candidates = [logs / "build-target.log"]
                if logs.is_dir():
                    candidates.extend(
                        sorted(
                            logs.glob("build-*.log"),
                            key=lambda path: path.stat().st_mtime,
                            reverse=True,
                        )
                    )
                for path in candidates:
                    if path.is_file():
                        log_tail = path.read_text(
                            encoding="utf-8", errors="replace"
                        )[-4000:]
                        break
        except OSError:
            log_tail = ""
        try:
            spec = self.store.read_artifact("cve-spec.json")
        except PipelineError:
            return (
                f"## Build failure log (tail)\n```\n{log_tail}\n```"
                if log_tail else ""
            )
        try:
            return registry_mod.build_context(
                spec=spec,
                task_dir=self.store.path("task"),
                settings=self.config.sources,
                log_tail=log_tail,
            )
        except Exception:  # noqa: BLE001 - registry lookup is best effort
            return (
                f"## Build failure log (tail)\n```\n{log_tail}\n```"
                if log_tail else ""
            )

    def _repair_engine(self):
        if self._repair is None:
            try:
                self._repair = RepairEngine(self.config, self._ledger(), role="repairer")
            except Exception as exc:  # noqa: BLE001 - repair is optional
                self._repair = False
                self._repair_error = str(exc)
        return self._repair or None

    def _task_files(self) -> dict[str, str]:
        """The authoring view of the task.

        Target files are shown as the bundle wrote them, so a package pin is
        still the ``{{REF}}`` placeholder rather than the vulnerable variant's
        substituted release. The harness substitutes the right ref per variant
        when it renders. Framework-owned files (the target Dockerfile, the
        secret entrypoint, the instruction) are shown as rendered. The verifier
        is not passed at all, so it cannot be edited and does not become a
        target the agent writes against.
        """
        root = self.store.path("task")
        if not root.is_dir():
            return {}
        overlay = self._task_overlay()
        try:
            self._ensure_synthesis()
        except (PipelineError, TaskError, OSError):
            pass
        rendered: dict[str, str] = {}
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            name = path.relative_to(root).as_posix()
            if (
                name.startswith("environment/")
                or name == POC_PATH
                or name == "instruction.md"
            ):
                rendered[name] = path.read_text(encoding="utf-8")
        raw_target: dict[str, str] = {}
        if self.synthesis is not None:
            for name, body in (self.synthesis.target.get("files") or {}).items():
                # The Dockerfile is post-processed by the generator (apt retry
                # wrapper and the synthesis layer); editing the raw copy would
                # silently drop those. The entrypoint is generated from
                # start_command. Both stay rendered.
                if name in {"Dockerfile", "entrypoint.sh"}:
                    continue
                raw_target[f"environment/target/{name}"] = body
        files: dict[str, str] = {}
        for name, body in rendered.items():
            base = raw_target.get(name, body)
            files[name] = base if name in FRAMEWORK_PATHS else overlay.get(name, base)
        for name, body in raw_target.items():
            if name not in files:
                files[name] = overlay.get(name, body)
        for name, body in overlay.items():
            if (
                name not in files
                and name not in FRAMEWORK_PATHS
                and (name.startswith("environment/") or name == POC_PATH)
            ):
                files[name] = body
        return files

    def _reference_poc(self) -> str | None:
        """Read the trusted exploit as read-only repair context."""
        path = self.store.path("task", "tests", "reference_poc.py")
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return None

    def _repair_log(self) -> list[dict]:
        try:
            log = self.store.read_artifact("repair-log.json")
        except PipelineError:
            return []
        return list(log) if isinstance(log, list) else []

    def _matrix_repair_error(self, matrix: MatrixResult, outcome: EvaluationOutcome) -> TaskError | None:
        """Route failed measurements without weakening any acceptance gate."""
        if outcome.evaluation["admission_status"] == "released":
            return None
        checks = [*outcome.hard_conditions, *outcome.evaluation.get("framework_health", [])]
        failed = {check["id"]: check["detail"] for check in checks if not check["passed"]}
        records = matrix.records
        if not failed:
            return TaskError("infra_error", "Quarantine has no diagnostic checks", detail={
                "recovery_action": "blocked", "recovery_reason": "framework must explain its quarantine verdict"})
        details = {"failed_hard_conditions": failed}
        observed = {r.get("experiment_id") for r in records}
        framework_negative = any(
            f"negative_{r.get('experiment_id')}" in failed and (r.get("_audit") or {}).get("mode") == "framework-verifier"
            for r in records)
        if ("fault_T12" in failed and "T12" in observed) or framework_negative:
            return TaskError("grader_failure", "Framework self-test failed: " + str(failed), detail={
                **details, "recovery_action": "blocked", "recovery_reason": "repair the fixed verifier/framework before retrying; author cannot change it"})
        from .retries import TRANSIENT_BUILD, TRANSIENT_MODEL
        abort = str(getattr(matrix, "aborted_detail", "") or "")
        if TRANSIENT_BUILD.search(abort) or TRANSIENT_MODEL.search(abort):
            return TaskError("infra_error", abort, detail=details)
        measured_unhealthy = any((r.get("health") or {}).get("ok") is False for r in records
                                if r.get("experiment_id") in {"T01", "T02", "T03", "T04"})
        infra_records = any(r.get("error_category") in {"infra_error", "build_error"} for r in records)
        missing_only = {"T20-sampling", "T05-negatives", "infra_error_rate", "fault_T12",
                        "clean_rebuild_vulnerable", "clean_rebuild_fixed"}
        if not records or (infra_records and not measured_unhealthy) or set(failed) <= missing_only:
            return TaskError("infra_error", "Complete or repeat the missing/invalid measurements: " + str(failed), detail=details)
        lines = [f"{key}: {value}" for key, value in sorted(failed.items())]
        for record in records[-12:]:
            detail = self._trial_failure_detail(record)
            if detail:
                lines.append(f"{record.get('trial_id')}: {detail}")
        negative_accepted = any(f"negative_{r.get('experiment_id')}" in failed and r.get("reward") == 1.0 for r in records)
        category = "grader_failure" if negative_accepted else "validation_error"
        return TaskError(category, "Candidate failed acceptance; repair source, packaging, PoC or evidence. "
            "Keep the fixed verifier and all thresholds unchanged. " + "; ".join(lines[:16]), detail={
                **details, "recovery_action": "author",
                "recovery_reason": "candidate failure needs author diagnosis; request evidence review if the refs or fix are wrong"})

    def _trial_failure_detail(self, record: dict) -> str:
        """Describe a failed trial without echoing the secret."""
        if record["experiment_id"] == "T03" and record["goal_result"] == GOAL_PASSING:
            return ""
        status = str(record["trigger_evidence"]["detail"])
        held = (
            status == "fixed_variant_holds"
            and record["health"]["ok"]
            and (record.get("reward") or 0.0) == 0.0
        )
        if record["experiment_id"] == "T04" and held:
            return ""
        parts = [
            f"status={status}",
            f"healthy={record['health']['ok']}",
            f"goal={record['goal_result']}",
        ]
        evidence = self._read_trial_evidence(record)
        if evidence.get("status") == "oracle_failure":
            # The vulnerable reference run produced no token, so its stderr is
            # safe to quote: health passed and the exploit was rejected.
            message = str(evidence.get("reference_error") or "").strip()
            if message:
                parts.append(f"reference_stderr={message[-400:]!r}")
        return " ".join(parts)

    @staticmethod
    def _read_trial_evidence(record: dict) -> dict:
        path = str((record.get("_audit") or {}).get("evidence") or "")
        if not path:
            return {}
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _author_failure_report(self, error: TaskError) -> str:
        """A compact, bounded report for the resumed authoring session."""
        parts = [
            f"category={error.category.code}",
            f"message={error}",
        ]
        if error.detail:
            parts.append(
                "detail="
                + json.dumps(error.detail, ensure_ascii=False, default=str)[:3000]
            )
        try:
            evaluation = self.store.read_artifact("evaluation.json")
        except PipelineError:
            evaluation = {}
        reasons = evaluation.get("failure_reasons") or []
        if reasons:
            parts.append("failure_reasons:\n- " + "\n- ".join(str(x) for x in reasons[:12]))
        try:
            trials = self.store.read_artifact("trials.json")
        except PipelineError:
            trials = {}
        for record in (trials.get("records") or [])[-10:]:
            if not isinstance(record, dict):
                continue
            parts.append(
                json.dumps(
                    {
                        "experiment": record.get("experiment_id"),
                        "goal": record.get("goal_result"),
                        "status": (record.get("trigger_evidence") or {}).get("detail"),
                        "reward": record.get("reward"),
                        "health": record.get("health"),
                    },
                    ensure_ascii=False,
                    default=str,
                )[:1200]
            )
        logs = self.store.path("build-logs")
        if logs.is_dir():
            candidates = sorted(
                logs.glob("**/*.log"),
                key=lambda path: path.stat().st_mtime,
                reverse=True,
            )
            for path in candidates[:3]:
                try:
                    tail = path.read_text(encoding="utf-8", errors="replace")[-2500:]
                except OSError:
                    continue
                parts.append(f"--- {path.name} (tail) ---\n{tail}")
        workspace = authoring.workspace_for(self.store.root)
        probe_path = workspace / authoring.PROBE_STATE_FILE
        if probe_path.is_file():
            try:
                probe = read_json(probe_path)
                parts.append(
                    "last author probe="
                    + json.dumps(probe, ensure_ascii=False, default=str)[:3000]
                )
            except (OSError, ValueError):
                pass
        return "\n\n".join(parts)

    @telemetry.pipeline_stage("author_repair", expects_usage=False)
    def _resume_author(self, error: TaskError) -> bool:
        """Continue the same native Claude Code session after a final verdict.

        The workspace and the session id are the state. A resume sees the whole
        conversation, the evidence, the application it wrote and the probe
        history, so it does not have to reconstruct the task from a prose
        error the way the old JSON repair loop did.
        """
        job = self.store.load()
        used = int(job.attempts.get("author_resume", 0))
        if used >= self.config.pipeline.author_max_resumes:
            return False
        workspace_root = authoring.workspace_for(self.store.root)
        if not (workspace_root / authoring.BUNDLE_FILE).is_file():
            return False
        try:
            self._ensure_synthesis()
        except (PipelineError, TaskError, OSError):
            pass
        session_id = ""
        try:
            session = self.store.read_artifact("author-session.json")
            session_id = str((session.get("outcome") or {}).get("session_id") or "")
        except PipelineError:
            pass
        if not session_id and self.synthesis is not None:
            session_id = self.synthesis.session_id
        if self.discovery is None:
            try:
                self.discovery = discovery_mod.load(self.store.root, self.cve_id)
            except (PipelineError, OSError):
                return False
        try:
            evidence = self._evidence()
        except (PipelineError, OSError):
            evidence = {}
        workspace = authoring.prepare_workspace(
            run_dir=self.store.root,
            cve_id=self.cve_id,
            discovery=self.discovery,
            evidence=evidence,
            revision=job.revision,
            model=self.config.model_for("author").model,
        )
        report = self._author_failure_report(error)
        review = (error.detail or {}).get("solver_review")
        scope = (error.detail or {}).get("revision_scope")
        if review:
            write_json(workspace.root / "inputs" / "solver-review.json", review)
            report += (
                "\n\nThe full solver review is at inputs/solver-review.json. "
                "Read it before changing the presentation."
            )
            if scope == "unintended_solution":
                trial = next(
                    (
                        item for item in (review.get("solver") or {}).get("trials") or []
                        if item.get("evidence_status") == "fixed_submission_failed"
                    ),
                    None,
                )
                if trial:
                    source = solver_review_mod.solver_poc_path(trial)
                    if source is not None:
                        destination = workspace.root / "inputs" / "solver-poc.py"
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(source, destination)
                        report += (
                            "\n\nThe solver's submitted PoC is at "
                            "inputs/solver-poc.py. Reproduce it with "
                            "`harbor-author probe --submitted inputs/solver-poc.py`."
                        )
                    if trial.get("trial_dir"):
                        evidence_path = (
                            Path(str(trial["trial_dir"])) / "verifier" / "evidence.json"
                        )
                        if evidence_path.is_file():
                            shutil.copy2(
                                evidence_path,
                                workspace.root / "inputs" / "solver-evidence.json",
                            )
                            report += (
                                "\nThe verifier evidence is at "
                                "inputs/solver-evidence.json."
                            )
                prompt = authoring.unintended_solution_prompt(report)
            elif (review.get("review") or {}).get("fidelity") in {"uncertain", "rejected"}:
                prompt = authoring.resume_prompt(report + "\nRepair the CVE mechanism/evidence mismatch; presentation hints alone cannot fix fidelity.")
            else:
                prompt = authoring.solver_review_prompt(report)
        else:
            prompt = authoring.resume_prompt(report)
        workspace.submission_path.unlink(missing_ok=True)
        revision_before_session = self.store.load().revision
        with telemetry.details(reason="repair", repair_round=used + 1):
            outcome = self._run_author_session(
                workspace,
                prompt=prompt,
                resume=session_id or None,
            )
        decision = workspace.status()
        if decision != "submitted":
            if decision == "declined":
                declined = read_json(workspace.declined_path)
                reason = str(declined.get("reason") or "the author declined")[:1000]
                raise authoring.decline_error(reason)
            # A resume that did not submit still consumed the session quota;
            # otherwise a broken session could be retried forever through
            # _prepare_retry.
            failed = self.store.load()
            failed.attempts["author_resume"] = used + 1
            self.store.save(failed)
            return False
        try:
            raw = authoring.assemble_bundle(workspace.root)
            recorded_submission = read_json(workspace.submission_path)
            fresh = digest(raw) == recorded_submission.get("bundle_digest")
        except (PipelineError, OSError, ValueError):
            fresh = False
        if not fresh:
            # The agent edited after its last submit (or the file was not a
            # real submission). Do not treat it as a verified state.
            failed = self.store.load()
            failed.attempts["author_resume"] = used + 1
            self.store.save(failed)
            return False
        job = self.store.load()
        if job.state != "REPAIRING":
            try:
                job = self.store.transition(
                    job, "REPAIRING", f"author resume {used + 1}"
                )
            except PipelineError:
                # A state that cannot enter REPAIRING is not the author's to
                # fix; leave the original verdict in place.
                return False
        if job.revision == revision_before_session:
            job.revision += 1
        job.attempts["author_resume"] = used + 1
        job.attempts["repair"] = int(job.attempts.get("repair", 0)) + 1
        self.store.save(job)
        self._consume_author_workspace(workspace, outcome)
        self._clear_derived()
        return True

    @telemetry.pipeline_stage("repair")
    def _attempt_repair(self, error: TaskError) -> bool:
        """Try one bounded repair; return True when the pipeline may resume."""
        if recovery_decision(error)["action"] != "author":
            return False
        if self.auto and self.config.pipeline.authoring == "agent":
            while True:
                before = int(self.store.load().attempts.get("author_resume", 0))
                if self._resume_author(error):
                    return True
                after = int(self.store.load().attempts.get("author_resume", 0))
                if after <= before or after >= self.config.pipeline.author_max_resumes:
                    exhausted = after >= self.config.pipeline.author_max_resumes
                    error.detail.update(recovery_action="stop" if exhausted else "blocked", recovery_reason=
                                        "author repair allowance exhausted" if exhausted else "no resumable author workspace is available")
                    return False
        job = self.store.load()
        used = int(job.attempts.get("repair", 0))
        if used >= self.config.pipeline.max_repairs:
            return False
        if not self.store.path("task").is_dir():
            return False
        try:
            self.store.read_artifact("cve-spec.json")
        except PipelineError:
            return False
        engine = self._repair_engine()
        if engine is None:
            return False
        files = self._task_files()
        overlay = self._overlay()
        self.store.fail(job, error)
        job = self.store.transition(
            self.store.load(), "REPAIRING", f"model repair {used + 1}"
        )
        job.revision += 1
        job.attempts["repair"] = used + 1
        self.store.save(job)
        self._repair_images = {}
        self._repair_prune_bases = []
        # A resume can enter repair before ``synthesize()`` has loaded the
        # bundle, so read the pinned release and the authoring bundle from disk
        # instead of assuming the in-memory attributes are populated.
        spec = self.store.read_artifact("cve-spec.json")
        pinned_ref = None
        try:
            self._ensure_synthesis()
            synthesis = self.synthesis or synthesis_mod.load(
                self.store.root, self.cve_id
            )
            pinned_ref = str(synthesis.versions.get("vulnerable_ref") or "") or None
            bundle = synthesis.bundle
        except (PipelineError, TaskError, OSError):
            synthesis = None
            bundle = {}
        try:
            result = engine.repair(
                cve_id=self.cve_id,
                revision=job.revision,
                error=error,
                spec=spec,
                bundle=bundle,
                files=files,
                previous=overlay,
                reference=self._reference_poc(),
                pinned_ref=pinned_ref,
                tools=RepairTools(
                    debug=self._debug_repair_run,
                    build=self._repair_build_run,
                    registry=self._repair_registry_lookup,
                    exec_image=self._repair_exec_run,
                    inspect_package=self._repair_inspect_package,
                    on_step=lambda entry: self._repair_trace_step(
                        used + 1, job.revision, entry
                    ),
                ),
                context=self._repair_context(error),
            )
        except TaskError as exc:
            self._append_repair_log(used + 1, error, files, model="unavailable", failure=str(exc))
            self.store.fail(self.store.load(), error)
            return False
        finally:
            self._cleanup_repair_images()
        self._append_repair_log(used + 1, error, files, result=result)
        if not (result.files or result.spec_changed or result.bundle_changed):
            # A provider outage or an unusable reply says nothing about the
            # candidate. Keep it retryable so a resume can try the repair
            # again; only a repair that ran and proposed nothing leaves the
            # original validation verdict in place.
            failure = (
                TaskError("infra_error", f"Repair provider failed: {result.error}")
                if result.error
                else error
            )
            self.store.fail(self.store.load(), failure)
            return False
        if result.spec_changed and result.spec:
            try:
                frozen = freeze(result.spec, self.policy.policy_version)
            except Exception as exc:  # noqa: BLE001 - schema or consistency
                failure = TaskError(
                    "generation_error",
                    f"Repair produced a spec that cannot be frozen: {exc}",
                )
                self.store.fail(self.store.load(), failure)
                return False
            self.store.write_artifact("cve-spec.json", frozen)
            spec = frozen
        if result.bundle_changed and result.bundle:
            base = synthesis or synthesis_mod.Synthesis(
                cve_id=self.cve_id,
                bundle=result.bundle,
                model_identity="repair",
                usage={},
                prompt_sha256="",
                generated_at="",
                digest=digest(result.bundle),
            )
            updated = synthesis_mod.Synthesis(
                cve_id=self.cve_id,
                bundle=result.bundle,
                model_identity=base.model_identity,
                usage=base.usage,
                prompt_sha256=base.prompt_sha256,
                generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                digest=digest(result.bundle),
            )
            self.store.write_artifact("synthesis.json", updated.to_json())
            self.synthesis = updated
        if result.files:
            overlay.update(result.files)
            self.store.write_artifact("repair-overlay.json", overlay)
        return True

    def _repair_trace_step(self, attempt: int, revision: int, entry: dict) -> None:
        """Append one live agent step so a long repair is observable."""
        path = self.store.path("repair-trace.jsonl")
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "attempt": attempt,
            "revision": revision,
            **entry,
        }
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")

    def _append_repair_log(self, attempt, error, files, *, result=None, model="", failure=None) -> None:
        from .repair import RepairResult

        entry = repair_log_entry(
            attempt=attempt,
            result=result or RepairResult({}, "", model or "unavailable", {}, failure),
            error=error,
            files_before=files,
        )
        log = self._repair_log()
        log.append(entry)
        self.store.write_artifact("repair-log.json", log)

    def _prepare_retry(self, job):
        """QUARANTINED jobs may only leave through REPAIRING.

        A transient failure is retried by resuming the stage that failed: the
        inputs are unchanged, so re-running them is the retry. A model-authored
        defect is different. Re-running the same files reproduces the same
        verdict, so a resume must first ask the repair model for another
        bounded change; otherwise a run that was interrupted just before its
        last allowed repair could never use it.
        """
        if job.state != "QUARANTINED":
            return job
        error = job.error or {}
        if (error.get("detail") or {}).get("automatic_retry_exhausted"):
            return job
        used = int(job.attempts.get("retry", 0))
        category = str(error.get("category") or "")
        from .retries import infrastructure_retry_limit
        recovery = recovery_decision(error)
        if recovery["action"] not in {"retry", "author", "blocked"}:
            return job
        # Keep the explicit infrastructure budget separate from author repair
        # attempts.  A retryable Docker/Harbor/source failure must not inherit
        # the much larger max_repairs allowance, while blocked reports still
        # retain the operator's normal repair budget.
        default_limit = (
            self.config.pipeline.max_infra_retries
            if recovery["action"] == "retry"
            else self.config.pipeline.max_repairs
        )
        retry_limit = infrastructure_retry_limit(error, default_limit)
        if recovery["action"] == "blocked":
            # Automatic workers stop on blocked reports. A later explicit
            # run/batch invocation may retry after the operator fixes the cause.
            retry_limit = self.config.pipeline.max_repairs
        if recovery["action"] in {"retry", "blocked"} and used >= retry_limit:
            job.error = {**error, "retryable": False, "recovery": {
                "action": "stop", "reason": "infrastructure retry allowance exhausted"}}
            self.store.save(job)
            return job
        # A native authoring session that ended without a submission is not a
        # generic infrastructure fault; its own session budget is the right
        # ceiling. Other infra errors (Docker, Harbor) keep the wider retry
        # allowance.
        if (
            self.config.pipeline.authoring == "agent"
            and (error.get("detail") or {}).get("author_status")
            and used >= self.config.pipeline.author_max_resumes + 1
        ):
            return job
        if recovery["action"] == "retry":
            # Stage-local cooldowns still apply; cap this checkpoint delay so
            # one broken candidate does not monopolize a worker indefinitely.
            time.sleep(min(30, 2 ** (min(used, 4) + 1)))
        if recovery["action"] == "author":
            native = self.auto and self.config.pipeline.authoring == "agent"
            counter, limit = ("author_resume", self.config.pipeline.author_max_resumes) if native else ("repair", self.config.pipeline.max_repairs)
            if int(job.attempts.get(counter, 0)) >= limit:
                return job
            job.attempts["retry"] = used + 1
            self.store.save(job)
            stored = TaskError(
                category,
                str(error.get("message") or "retry of an auto-repairable failure"),
                detail=dict(error.get("detail") or {}),
            )
            self._attempt_repair(stored)
            return self.store.load()
        if recovery["action"] not in {"retry", "blocked"}:
            return job
        job.attempts["retry"] = used + 1
        self.store.save(job)
        return self.store.transition(
            job, "REPAIRING", f"retry {used + 1} after {error.get('category')}"
        )

    def _report(
        self, job, task, image_set, outcome, release, matrix, *, solver_review=None
    ) -> PipelineReport:
        evaluation = outcome.evaluation if outcome else None
        if solver_review is None:
            try:
                solver_review = self.store.read_artifact("solver-review.json")
            except PipelineError:
                solver_review = None
        return PipelineReport(
            cve_id=self.cve_id,
            run_id=self.run_id,
            state=job.state,
            task_digest=task.task_digest if task else job.artifacts.get("task-manifest.json"),
            image_digest=(image_set or {}).get("target_digest"),
            quality_score=evaluation.get("quality_score") if evaluation else None,
            quality_tier=evaluation.get("quality_tier") if evaluation else None,
            admission_status=evaluation["admission_status"] if evaluation else None,
            release=release,
            evaluation=evaluation,
            trials=(matrix.records if matrix is not None and hasattr(matrix, "records") else []),
            error=job.error,
            budget=self._ledger().snapshot(),
            solver_review=solver_review,
        )

    def _stored_report(self, job) -> PipelineReport:
        """Report the best evidence available on disk without re-running stages."""

        def artifact(name: str):
            try:
                return self.store.read_artifact(name)
            except PipelineError:
                return None

        evaluation = artifact("evaluation.json")
        trials = artifact("trials.json") or {}
        manifest = artifact("task-manifest.json") or {}
        image_set = artifact("image-set.json") or {}
        release = artifact("release.json")
        review = artifact("solver-review.json")
        return PipelineReport(
            cve_id=self.cve_id,
            run_id=self.run_id,
            state=job.state,
            task_digest=manifest.get("task_digest"),
            image_digest=image_set.get("target_digest"),
            quality_score=evaluation.get("quality_score") if evaluation else None,
            quality_tier=evaluation.get("quality_tier") if evaluation else None,
            admission_status=evaluation["admission_status"] if evaluation else None,
            release=release,
            evaluation=evaluation,
            trials=trials.get("records", []),
            error=None if job.state in {"VALIDATED", "RELEASED"} else job.error,
            budget=self._ledger().snapshot(),
            solver_review=review,
        )


def _reload_evaluation(data: dict) -> EvaluationOutcome:
    return EvaluationOutcome(evaluation=data, dimensions={}, hard_conditions=data.get("hard_conditions", []))


def _reload_matrix(data: dict) -> MatrixResult:
    """Rebuild the scoring view of a matrix stored in ``trials.json``.

    ``derived_records`` holds the T01/T02 health verdicts copied from T03/T04;
    the evaluator saw them as part of ``records`` during validation, so a
    re-score must fold them back in.
    """
    expectations: dict[str, Expectation] = {}
    for item in data.get("expectations") or []:
        expectations[item["experiment_id"]] = Expectation(
            item["experiment_id"],
            bool(item.get("met")),
            str(item.get("detail") or ""),
            str(item.get("observed_status") or ""),
            item.get("error_category"),
        )
    return MatrixResult(
        records=list(data.get("records") or []) + list(data.get("derived_records") or []),
        expectations=expectations,
        verdicts=list(expectations.values()),
        errors=list(data.get("errors") or []),
        aborted_at=data.get("aborted_at"),
        aborted_detail=str(data.get("aborted_detail") or ""),
        matrix_repeats=data.get("matrix_repeats"),
        framework_checks=dict(data.get("framework_checks") or {}),
        validation_signature=data.get("validation_signature"),
        seed_errors=list(data.get("seed_errors") or []),
        cold_rebuild=data.get("cold_rebuild", False),
    )


def _tree_digest(root: Path) -> str:
    from .util import tree_hashes

    return digest(tree_hashes(root))
