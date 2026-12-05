"""ARES Planner — decompose a goal into ordered, gated steps.

A plan is a list of steps. Each step names an action, a target and
a risk level, exactly like an Orchestrator proposal. Sensitive
actions and high/critical risk steps are flagged
``needs_approval=True`` — the planner never approves anything and
never executes anything. Execution stays with the Orchestrator,
gated by the Policy Engine and a human.

Plans are persisted in a MemoryStore (kind="plan") so they survive
a restart, and can be reloaded by id.
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass, field

from ..memory.store import MemoryStore
from ..policy.engine import HIGH_RISK, SENSITIVE_ACTIONS

# Simple goal → step templates. A goal that matches no template gets
# one generic "investigate, then act with approval" step list.
_TEMPLATES: list[tuple[str, list[tuple[str, str, str]]]] = [
    (r"scan|audit.*code|review.*code", [
        ("scan.file", "target", "medium"),
        ("read.log", "target", "low"),
        ("report.findings", "target", "low"),
    ]),
    (r"incident|breach|attack", [
        ("read.log", "target", "medium"),
        ("scan.host", "target", "high"),
        ("block.ip", "target", "critical"),
        ("report.findings", "target", "low"),
    ]),
    (r"harden|secure|protect", [
        ("scan.host", "target", "medium"),
        ("modify.config", "target", "high"),
        ("report.findings", "target", "low"),
    ]),
]


@dataclass
class PlanStep:
    action: str
    target: str
    risk: str = "medium"
    needs_approval: bool = False
    done: bool = False
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "action": self.action, "target": self.target,
            "risk": self.risk, "needs_approval": self.needs_approval,
            "done": self.done, "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PlanStep":
        return cls(
            action=str(data["action"]), target=str(data["target"]),
            risk=str(data.get("risk", "medium")),
            needs_approval=bool(data.get("needs_approval", False)),
            done=bool(data.get("done", False)),
            note=str(data.get("note", "")),
        )


@dataclass
class Plan:
    plan_id: str
    goal: str
    steps: list[PlanStep] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "plan_id": self.plan_id, "goal": self.goal,
            "steps": [s.to_dict() for s in self.steps],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Plan":
        return cls(
            plan_id=str(data["plan_id"]), goal=str(data["goal"]),
            steps=[PlanStep.from_dict(s) for s in data.get("steps", [])],
        )

    def next_step(self) -> PlanStep | None:
        for step in self.steps:
            if not step.done:
                return step
        return None

    def mark_done(self, index: int) -> None:
        if not 0 <= index < len(self.steps):
            raise IndexError("step index out of range")
        self.steps[index].done = True

    @property
    def progress(self) -> float:
        if not self.steps:
            return 1.0
        return sum(1 for s in self.steps if s.done) / len(self.steps)


def _steps_for_goal(goal: str, target: str) -> list[PlanStep]:
    lowered = goal.lower()
    for pattern, template in _TEMPLATES:
        if re.search(pattern, lowered):
            steps = []
            for action, _t, risk in template:
                steps.append(PlanStep(
                    action=action, target=target, risk=risk,
                    needs_approval=action in SENSITIVE_ACTIONS or risk in HIGH_RISK,
                ))
            return steps
    return [PlanStep(action="read.log", target=target, risk="low",
                     needs_approval=False, note="Investigate first, then plan."),
            PlanStep(action="report.findings", target=target, risk="low",
                     needs_approval=False)]


@dataclass
class Planner:
    store: MemoryStore | None = None

    def create_plan(self, goal: str, target: str = "target") -> Plan:
        if not goal or not goal.strip():
            raise ValueError("goal must be a non-empty string")
        plan = Plan(
            plan_id=secrets.token_hex(6),
            goal=goal.strip(),
            steps=_steps_for_goal(goal, target),
        )
        if self.store is not None:
            self.store.put("plan", plan.plan_id, json.dumps(plan.to_dict()))
        return plan

    def save(self, plan: Plan) -> None:
        if self.store is None:
            raise RuntimeError("Planner has no memory store configured.")
        self.store.put("plan", plan.plan_id, json.dumps(plan.to_dict()))

    def load(self, plan_id: str) -> Plan | None:
        if self.store is None:
            return None
        raw = self.store.get("plan", plan_id)
        if raw is None:
            return None
        return Plan.from_dict(json.loads(raw))

    def list_plans(self) -> list[Plan]:
        if self.store is None:
            return []
        plans = []
        for entry in self.store.list("plan"):
            try:
                plans.append(Plan.from_dict(json.loads(entry["value"])))
            except (ValueError, KeyError, TypeError):
                continue  # a corrupt stored plan must not break listing
        return plans
