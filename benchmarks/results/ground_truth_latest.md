# Ground Truth Benchmark Results

**Date:** 2026-12-09 13:15:57 UTC
**Dataset:** 30 agents, 64 scenarios (34 TP, 30 TN)

## Summary

| Component | TP | FP | FN | Precision | Recall | F1 |
|---|--:|--:|--:|--:|--:|--:|
| Chain Analyzer | 17 | 0 | 7 | 100.0% | 70.8% | 82.9% |
| Skill CVE Matcher (name only, before spec 164) | 23 | 23 | 7 | 50.0% | 76.7% | 60.5% |
| Skill CVE Matcher | 23 | 21 | 7 | 52.3% | 76.7% | 62.2% |
| Tool Classifier | 34 | 16 | 12 | 68.0% | 73.9% | 70.8% |
| Scenario Verdict | 34 | 3 | 0 | 91.9% | 100.0% | 95.8% |
| **Macro Average** | | | | **78.0%** | **80.4%** | **77.9%** |

The Skill CVE Matcher row checks each tool's package version (spec 164); the name-only row is the matcher before that check. For an unpinned `>=` fixture the check reads the range's lower bound as the version, so that row is a lower-bound reading, not an installed version. The macro average counts the version-checked row.

