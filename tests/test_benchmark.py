"""Unit and integration tests for PhishGuard Golden Corpus Benchmark & Confusion Matrix Engine."""

from pathlib import Path

from phishguard.benchmark import BenchmarkReport, BenchmarkRunner, GroundTruthLabel


def test_benchmark_load_corpus_includes_samples_and_synthetic():
    """Verify corpus loader discovers on-disk samples and generates synthetic lures."""
    runner = BenchmarkRunner()
    samples = runner.load_corpus(corpus_dir=Path("samples"), include_synthetic=True)
    assert len(samples) >= 11
    labels = {s.label for s in samples}
    assert GroundTruthLabel.BENIGN in labels
    assert GroundTruthLabel.PHISHING in labels


def test_benchmark_run_metrics_and_confusion_matrix():
    """Verify benchmark run computes valid accuracy, precision, recall, F1, and latency."""
    runner = BenchmarkRunner()
    report = runner.run(corpus_dir=Path("samples"), include_synthetic=True)

    assert isinstance(report, BenchmarkReport)
    assert report.total_samples >= 11
    cm = report.confusion_matrix
    assert (cm.true_positives + cm.false_positives + cm.true_negatives + cm.false_negatives) == report.total_samples
    assert 0.8 <= report.accuracy <= 1.0
    assert 0.8 <= report.precision <= 1.0
    assert 0.8 <= report.recall <= 1.0
    assert 0.8 <= report.f1_score <= 1.0
    assert report.latency.mean_ms > 0.0
    assert report.latency.p95_ms >= report.latency.p50_ms
    assert report.latency.throughput_eps > 0.0


def test_benchmark_export_markdown():
    """Verify Markdown report export renders confusion matrix and per-sample breakdown."""
    runner = BenchmarkRunner()
    report = runner.run(corpus_dir=Path("samples"), include_synthetic=False)
    md = BenchmarkRunner.export_markdown(report)

    assert "# PhishGuard SOC Detection Benchmark Report" in md
    assert "## 1. Classification Metrics" in md
    assert "## 2. Confusion Matrix" in md
    assert "## 3. Pipeline Latency & Throughput" in md
    assert "phishing_account_alert.eml" in md
