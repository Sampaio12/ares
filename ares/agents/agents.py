"""Agents — specialised analysts. Agents propose, never execute.

Each agent returns a structured finding/proposal. Execution is
always the Orchestrator's job, gated by the Policy Engine.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..core.orchestrator import Proposal


@dataclass
class Finding:
    agent: str
    title: str
    severity: str  # low | medium | high | critical
    detail: str
    recommendation: str


class BaseAgent:
    name = "base"

    def analyse(self, context: dict) -> list[Finding]:
        raise NotImplementedError

    def propose(self, finding: Finding, action: str, target: str) -> Proposal:
        return Proposal(
            agent=self.name, action=action, target=target,
            risk=finding.severity, reason=finding.title,
        )


class SecurityAnalyst(BaseAgent):
    name = "security-analyst"

    def analyse(self, context: dict) -> list[Finding]:
        out = []
        for alert in context.get("alerts", []):
            out.append(Finding(
                self.name, f"Suspicious alert: {alert.get('type', 'unknown')}",
                alert.get("severity", "medium"),
                str(alert), "Review the alert and correlate it with other events.",
            ))
        return out


class VulnerabilityAnalyst(BaseAgent):
    name = "vulnerability-analyst"

    def analyse(self, context: dict) -> list[Finding]:
        out = []
        for f in context.get("scanner_findings", []):
            out.append(Finding(
                self.name, f"{f['rule_id']}: {f['message']}", f["severity"],
                f"{f['file']}:{f['line']}",
                f.get("fix", "Review and fix the flagged code."),
            ))
        return out


class ThreatIntelAgent(BaseAgent):
    name = "threat-intel"

    def analyse(self, context: dict) -> list[Finding]:
        out = []
        for ip, count in context.get("suspicious_ips", {}).items():
            out.append(Finding(
                self.name, f"Repeated failures from {ip}", "high" if count >= 5 else "medium",
                f"{count} failed attempts from {ip}.",
                "Consider blocking the IP after human approval.",
            ))
        return out


class IncidentResponseAgent(BaseAgent):
    name = "incident-response"

    def analyse(self, context: dict) -> list[Finding]:
        findings = context.get("findings", [])
        if not findings:
            return []
        critical = [f for f in findings if f.severity == "critical"]
        return [Finding(
            self.name,
            "Incident response plan needed" if critical else "Review findings",
            "critical" if critical else "medium",
            f"{len(findings)} findings, {len(critical)} critical.",
            "Contain, investigate, then remediate — one approved step at a time.",
        )]


class CodeAuditor(BaseAgent):
    name = "code-auditor"

    def analyse(self, context: dict) -> list[Finding]:
        return VulnerabilityAnalyst().analyse(context)


class CoordinatorAgent(BaseAgent):
    name = "coordinator"

    def __init__(self, agents: list[BaseAgent] | None = None):
        # CodeAuditor is kept as a standalone agent; it is not in the
        # default coordinator list because it would duplicate the
        # VulnerabilityAnalyst findings on the same input.
        self.agents = agents or [
            SecurityAnalyst(), VulnerabilityAnalyst(), ThreatIntelAgent(),
            IncidentResponseAgent(),
        ]

    def analyse(self, context: dict) -> list[Finding]:
        out: list[Finding] = []
        for agent in self.agents:
            out.extend(agent.analyse(context))
        # Coordinator supervises; it never grants permissions.
        return out
