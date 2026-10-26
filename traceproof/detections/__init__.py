"""Detection engine and rule pack package for TraceProof."""

from traceproof.detections.auth_sequence import SuspiciousAuthSequenceRule
from traceproof.detections.base import BaseDetectionRule
from traceproof.detections.distributed_auth import DistributedAuthAttemptsRule
from traceproof.detections.engine import DetectionEngine, ExecutionResult, get_default_rules
from traceproof.detections.password_spray import PasswordSprayingRule
from traceproof.detections.suspicious_process import SuspiciousProcessExecutionRule

__all__ = [
    "BaseDetectionRule",
    "SuspiciousAuthSequenceRule",
    "PasswordSprayingRule",
    "DistributedAuthAttemptsRule",
    "SuspiciousProcessExecutionRule",
    "DetectionEngine",
    "ExecutionResult",
    "get_default_rules",
]
