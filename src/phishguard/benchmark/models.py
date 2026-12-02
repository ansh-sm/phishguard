"""
Pydantic data models for PhishGuard Golden Corpus Benchmarking & Latency Evaluation.
"""

from enum import Enum
from pydantic import BaseModel, Field


class GroundTruthLabel(str, Enum):
    BENIGN = "BENIGN"
    PHISHING = "PHISHING"


class CorpusSample(BaseModel):
    """A labeled email sample used for detection accuracy & latency benchmarking."""
    sample_id: str
    label: GroundTruthLabel
    category: str
    source: str
    raw_bytes: bytes = Field(exclude=True)


class SampleBenchmarkResult(BaseModel):
    """Evaluation outcome for a single corpus sample."""
    sample_id: str
    category: str
    expected_label: GroundTruthLabel
    predicted_verdict: str
    predicted_label: GroundTruthLabel
    score: float
    outcome: str = Field(description="TP, FP, TN, or FN")
    latency_ms: float


class ConfusionMatrix(BaseModel):
    """Binary classification confusion matrix (PHISHING vs BENIGN)."""
    true_positives: int = 0
    false_positives: int = 0
    true_negatives: int = 0
    false_negatives: int = 0


class LatencyMetrics(BaseModel):
    """Statistical latency distribution across evaluated samples."""
    min_ms: float = 0.0
    mean_ms: float = 0.0
    p50_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0
    max_ms: float = 0.0
    throughput_eps: float = Field(default=0.0, description="Throughput in emails per second")


class BenchmarkReport(BaseModel):
    """Consolidated accuracy, confusion matrix, and latency benchmark report."""
    run_id: str
    timestamp: str
    total_samples: int
    confusion_matrix: ConfusionMatrix
    accuracy: float = Field(description="Overall accuracy (0.0 to 1.0)")
    precision: float = Field(description="Precision (TP / (TP + FP))")
    recall: float = Field(description="Recall / TPR (TP / (TP + FN))")
    f1_score: float = Field(description="Harmonic mean of precision and recall")
    false_positive_rate: float = Field(description="FPR (FP / (FP + TN))")
    latency: LatencyMetrics
    results: list[SampleBenchmarkResult] = Field(default_factory=list)
