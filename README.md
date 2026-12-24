# Task 02: Analyze supplied network logs
Simulated, fictional practice case. No real systems or accounts were accessed. Prepared with AI assistance.

## Workflow
asset-register.csv (Task 1 baseline) + practice-data.csv -> validate -> classify -> log-analysis.csv and asset-summary.csv

## Files
- Input: practice-data.csv (transcribed from screenshots), asset-register.csv
- Output: log-analysis.csv, asset-summary.csv
- Tests: validation-results.csv, T01.log to T03.log, empty-data.csv, invalid-data.csv (deliberately altered, synthetic)
- Script: analyze_logs.py

## Classification rules (my assumptions, not supplied by the brief)
| Condition | Class |
|---|---|
| decision = deny | blocked |
| decision = review | pending_review |
| allow + access_denied | conflict_check (event and decision disagree) |
| allow + low severity | likely_false_positive |
| allow + medium or high | allowed_verify |

## Reproduce
Python 3, standard library only. Keep all files in one folder and run:

    python3 analyze_logs.py

For T02 and T03, run the command at the top of each log.

## Limitations
- The data has no confirmed true/false labels, so false positives are candidates, not proven.
- No timestamps, source IPs or users, so events cannot be correlated.
- blocked and pending_review events were not assessed as true or false alerts.
- Accepted values are those seen in the supplied data.
