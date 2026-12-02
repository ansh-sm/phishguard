"""
Golden Corpus Benchmark Runner for Detection Accuracy, Confusion Matrix & Latency Profiling.
"""

from datetime import datetime, timezone
import math
from pathlib import Path
import time
from typing import Optional
import uuid

from phishguard.benchmark.models import (
    BenchmarkReport,
    ConfusionMatrix,
    CorpusSample,
    GroundTruthLabel,
    LatencyMetrics,
    SampleBenchmarkResult,
)
from phishguard.engine.scorer import ScoringEngine
from phishguard.forensics.attachments import AttachmentForensicsEngine
from phishguard.forensics.auth import AuthResultsParser
from phishguard.forensics.headers import HeaderForensicsEngine
from phishguard.forensics.quishing import QuishingDetector
from phishguard.forensics.spoofing import SpoofingDetector
from phishguard.forensics.urls import UrlAnalyzer
from phishguard.generator.sample_generator import SampleGenerator
from phishguard.models.forensics import HeaderAnalysis
from phishguard.models.report import VerdictEnum
from phishguard.parser.eml_parser import EmlParser
from phishguard.rules.engine import RuleEngine


class BenchmarkRunner:
    """
    Evaluates PhishGuard's end-to-end offline detection pipeline against a labeled
    golden corpus of benign and malicious emails, computing confusion matrix metrics
    and per-email latency percentiles.
    """

    def __init__(self, rules_dir: Optional[Path] = Path("rules")) -> None:
        self.parser = EmlParser()
        self.header_engine = HeaderForensicsEngine()
        self.auth_parser = AuthResultsParser()
        self.spoofing_detector = SpoofingDetector()
        self.url_analyzer = UrlAnalyzer()
        self.attachment_engine = AttachmentForensicsEngine()
        self.quishing_detector = QuishingDetector()
        self.scoring_engine = ScoringEngine()
        self.rule_engine = (
            RuleEngine.from_directory(str(rules_dir))
            if rules_dir and rules_dir.is_dir()
            else None
        )

    def load_corpus(
        self,
        corpus_dir: Optional[Path] = Path("samples"),
        include_synthetic: bool = True,
    ) -> list[CorpusSample]:
        """Load labeled .eml files from disk and optionally augment with synthetic lures."""
        samples: list[CorpusSample] = []

        if corpus_dir and corpus_dir.exists():
            for eml_file in sorted(corpus_dir.glob("*.eml")):
                name_lower = eml_file.name.lower()
                is_benign = "benign" in name_lower or "clean" in name_lower or "legit" in name_lower
                label = GroundTruthLabel.BENIGN if is_benign else GroundTruthLabel.PHISHING
                category = "benign" if is_benign else eml_file.stem
                samples.append(
                    CorpusSample(
                        sample_id=eml_file.name,
                        label=label,
                        category=category,
                        source=str(eml_file),
                        raw_bytes=eml_file.read_bytes(),
                    )
                )

        if include_synthetic:
            gen = SampleGenerator()
            synthetic_specs = [
                ("synth-cred-01", "credential-harvest", GroundTruthLabel.PHISHING),
                ("synth-bec-01", "bec", GroundTruthLabel.PHISHING),
                ("synth-quishing-01", "quishing", GroundTruthLabel.PHISHING),
                ("synth-macro-01", "macro-invoice", GroundTruthLabel.PHISHING),
                ("synth-benign-01", "benign", GroundTruthLabel.BENIGN),
                ("synth-benign-02", "benign", GroundTruthLabel.BENIGN),
            ]
            for sid, lure, label in synthetic_specs:
                raw = gen.generate(lure).encode("utf-8")
                samples.append(
                    CorpusSample(
                        sample_id=sid,
                        label=label,
                        category=lure,
                        source="synthetic",
                        raw_bytes=raw,
                    )
                )

        return samples

    def _evaluate_sample(self, sample: CorpusSample) -> tuple[str, float, float]:
        """Run the offline detection pipeline on one sample and return (verdict, score, latency_ms)."""
        t0 = time.perf_counter()

        parsed = self.parser.parse_bytes(sample.raw_bytes, file_path=sample.sample_id)
        hops, orig_ip, h_anomalies, h_score = self.header_engine.analyze_headers(parsed)
        auth = self.auth_parser.parse(parsed.auth_results_headers)
        disp_spoof, reply_mismatch, puny, homo, target, s_anomalies, s_score = (
            self.spoofing_detector.analyze(parsed.metadata)
        )

        header_analysis = HeaderAnalysis(
            hops=hops,
            originating_ip=orig_ip,
            auth=auth,
            display_name_spoof=disp_spoof,
            reply_to_mismatch=reply_mismatch,
            lookalike_domain=bool(target),
            lookalike_target=target,
            punycode_detected=puny,
            homoglyph_detected=homo,
            anomalies=list(h_anomalies) + list(s_anomalies),
            risk_score=min(30.0, h_score + s_score),
        )

        urls = self.url_analyzer.extract_and_analyze(parsed.plain_body, parsed.html_body)
        attachments = [self.attachment_engine.inspect_attachment(att) for att in parsed.attachments]
        quishing = self.quishing_detector.analyze(parsed)
        matched_rules = (
            self.rule_engine.evaluate_all(
                parsed=parsed,
                headers=header_analysis,
                urls=urls,
                attachments=attachments,
                quishing=quishing,
            )
            if self.rule_engine
            else []
        )

        scores, verdict, _, _, _ = self.scoring_engine.calculate(
            headers=header_analysis,
            urls=urls,
            attachments=attachments,
            quishing=quishing,
            plain_body=parsed.plain_body,
            subject=parsed.metadata.subject,
            matched_rules=matched_rules,
        )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return verdict.value, round(scores.total_score, 2), round(elapsed_ms, 3)

    @staticmethod
    def _percentile(sorted_vals: list[float], pct: float) -> float:
        if not sorted_vals:
            return 0.0
        idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
        return round(sorted_vals[idx], 3)

    def run(
        self,
        corpus_dir: Optional[Path] = Path("samples"),
        include_synthetic: bool = True,
        samples: Optional[list[CorpusSample]] = None,
    ) -> BenchmarkReport:
        """Execute benchmark evaluation across all corpus samples."""
        target_samples = samples if samples is not None else self.load_corpus(
            corpus_dir=corpus_dir, include_synthetic=include_synthetic
        )

        results: list[SampleBenchmarkResult] = []
        latencies: list[float] = []
        tp = fp = tn = fn = 0

        for sample in target_samples:
            verdict_str, score, latency_ms = self._evaluate_sample(sample)
            latencies.append(latency_ms)

            is_flagged = verdict_str in (VerdictEnum.SUSPICIOUS.value, VerdictEnum.MALICIOUS.value)
            predicted_label = GroundTruthLabel.PHISHING if is_flagged else GroundTruthLabel.BENIGN

            if sample.label == GroundTruthLabel.PHISHING and predicted_label == GroundTruthLabel.PHISHING:
                outcome = "TP"
                tp += 1
            elif sample.label == GroundTruthLabel.BENIGN and predicted_label == GroundTruthLabel.PHISHING:
                outcome = "FP"
                fp += 1
            elif sample.label == GroundTruthLabel.BENIGN and predicted_label == GroundTruthLabel.BENIGN:
                outcome = "TN"
                tn += 1
            else:
                outcome = "FN"
                fn += 1

            results.append(
                SampleBenchmarkResult(
                    sample_id=sample.sample_id,
                    category=sample.category,
                    expected_label=sample.label,
                    predicted_verdict=verdict_str,
                    predicted_label=predicted_label,
                    score=score,
                    outcome=outcome,
                    latency_ms=latency_ms,
                )
            )

        total = len(results)
        accuracy = (tp + tn) / total if total else 0.0
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0

        sorted_lat = sorted(latencies)
        total_time_s = sum(latencies) / 1000.0
        latency_metrics = LatencyMetrics(
            min_ms=round(sorted_lat[0], 3) if sorted_lat else 0.0,
            mean_ms=round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
            p50_ms=self._percentile(sorted_lat, 50.0),
            p95_ms=self._percentile(sorted_lat, 95.0),
            p99_ms=self._percentile(sorted_lat, 99.0),
            max_ms=round(sorted_lat[-1], 3) if sorted_lat else 0.0,
            throughput_eps=round(total / total_time_s, 2) if total_time_s > 0 else 0.0,
        )

        return BenchmarkReport(
            run_id=f"BENCH-{uuid.uuid4().hex[:8].upper()}",
            timestamp=datetime.now(timezone.utc).isoformat(),
            total_samples=total,
            confusion_matrix=ConfusionMatrix(
                true_positives=tp,
                false_positives=fp,
                true_negatives=tn,
                false_negatives=fn,
            ),
            accuracy=round(accuracy, 4),
            precision=round(precision, 4),
            recall=round(recall, 4),
            f1_score=round(f1, 4),
            false_positive_rate=round(fpr, 4),
            latency=latency_metrics,
            results=results,
        )

    @staticmethod
    def export_markdown(report: BenchmarkReport) -> str:
        """Render a BenchmarkReport into GitHub-flavored Markdown."""
        cm = report.confusion_matrix
        lines = [
            f"# PhishGuard SOC Detection Benchmark Report ({report.run_id})",
            f"**Timestamp:** {report.timestamp}  ",
            f"**Total Evaluated Samples:** {report.total_samples}",
            "",
            "## 1. Classification Metrics",
            "| Metric | Value |",
            "| :--- | :--- |",
            f"| **Accuracy** | {report.accuracy * 100:.2f}% |",
            f"| **Precision** | {report.precision * 100:.2f}% |",
            f"| **Recall (TPR)** | {report.recall * 100:.2f}% |",
            f"| **F1-Score** | {report.f1_score * 100:.2f}% |",
            f"| **False Positive Rate** | {report.false_positive_rate * 100:.2f}% |",
            "",
            "## 2. Confusion Matrix",
            "| | Predicted PHISHING | Predicted BENIGN |",
            "| :--- | :---: | :---: |",
            f"| **Actual PHISHING** | {cm.true_positives} (TP) | {cm.false_negatives} (FN) |",
            f"| **Actual BENIGN** | {cm.false_positives} (FP) | {cm.true_negatives} (TN) |",
            "",
            "## 3. Pipeline Latency & Throughput",
            f"- **Mean Latency:** {report.latency.mean_ms:.2f} ms",
            f"- **P50 / P95 / P99:** {report.latency.p50_ms:.2f} ms / {report.latency.p95_ms:.2f} ms / {report.latency.p99_ms:.2f} ms",
            f"- **Throughput:** {report.latency.throughput_eps:.2f} emails/sec",
            "",
            "## 4. Per-Sample Breakdown",
            "| Sample ID | Category | Expected | Predicted | Score | Outcome | Latency (ms) |",
            "| :--- | :--- | :--- | :--- | :---: | :---: | :---: |",
        ]
        for r in report.results:
            lines.append(
                f"| `{r.sample_id}` | {r.category} | {r.expected_label.value} | "
                f"{r.predicted_verdict} | {r.score:.1f} | **{r.outcome}** | {r.latency_ms:.2f} |"
            )
        return "\n".join(lines)
