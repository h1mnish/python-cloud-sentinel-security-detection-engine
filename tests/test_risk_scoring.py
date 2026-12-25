from pathlib import Path

from src.detector.analyzer import AnalysisResult
from src.detector.risk_scorer import RiskScorer
from src.detector.rules import RuleManager


ROOT = Path(__file__).resolve().parents[1]


def test_medium_high_and_boundary_scores():
    scorer = RiskScorer()
    assert scorer.assess_score(39) == (39, "LOW")
    assert scorer.assess_score(40) == (40, "MEDIUM")
    assert scorer.assess_score(69) == (69, "MEDIUM")
    assert scorer.assess_score(70) == (70, "HIGH")
    assert scorer.assess_score(-8) == (0, "LOW")
    assert scorer.assess_score(1000) == (100, "HIGH")


def test_matched_rule_scores_are_bounded_and_explained():
    rules = RuleManager(ROOT / "config" / "rules.yaml")
    matches = tuple(
        rules.match_event({
            "event_name": "ConsoleLogin",
            "new_device": True,
            "new_location": True,
            "failed_login_count": 9,
        })
    )
    analysis = AnalysisResult("suspicious", True, matches, ("multiple findings",), {})
    assessment = RiskScorer().assess(analysis)
    assert assessment.risk_score == 80
    assert assessment.severity == "HIGH"
    assert "capped at 100" in assessment.explanation
