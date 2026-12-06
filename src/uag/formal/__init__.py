"""Formal verification utilities and Python-to-TLA+ trace-conformance checking."""

from uag.formal.trace_conformance import (
    ALL_TLA_PROPERTIES,
    TraceConformanceReport,
    TraceConformanceVerifier,
    TraceStep,
    TlaTraceState,
    verify_all_benchmark_traces,
)

__all__ = [
    "ALL_TLA_PROPERTIES",
    "TlaTraceState",
    "TraceConformanceReport",
    "TraceConformanceVerifier",
    "TraceStep",
    "verify_all_benchmark_traces",
]
