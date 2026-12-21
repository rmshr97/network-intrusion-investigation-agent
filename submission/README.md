# Submission evidence

[Demonstration video (03B)](../NetsLab-Investigation-03B-Live-OBS-Uncut.mp4) · [Evidence replay (02B)](../DEMO.md) · [Replay program](replay.py) · [Research report](../output/pdf/REPORT.pdf)

## Evidence

02B is the first completed investigation in the first fully measured pair. The [incident report](02B/incident.md), [assessment](02B/assessment.json), [claims](02B/claims.json), [execution trace with returned evidence](02B/trace.jsonl), [validation](02B/validation.json) and [resources](02B/resources.json) are byte-for-byte copies from the original collection. Their [SHA-256 values](02B/sha256.json) were checked against the slot receipt. The preview verifies those bytes. The assessment abstained despite a preliminary denial-of-service score of 0.504. The validator resolved 31 of 31 references. No completed human factual audit was available.

## H1 · Detector error (secondary)

[Validation sweep](validation.md) · [Held-out detector metrics](detector-test.json). The full detector test covers 213,679 rows. The 40-case RF subset in the metrics file describes the original schedule. Only the first five cases reached the agent comparison. Error rose from 1.26% at unanimity to 24.76% in the intermediate disagreement band, then fell to 21.63% above 0.25. This non-monotonic pattern gives H1 no consistent support. The high-minus-zero contrast was 20.37 percentage points (component-adjusted 95% CI 6.86 to 33.89). Error-ranking AUROC was 0.4612 by record and 0.4953 under equal component weighting.
## H2 · Computational efficiency and investigation quality (primary)

The [verified scores](results/scores.json) include all five attempted cases and report the three matched pairs separately under `primary.matched`. The [ten decisions and interruption records](results/decisions.json) document the denominators. The [resource log](resource-log.json) retains the original Windows EMI counter readings. The reduced scoring export has its own receipt. The full benchmark remains incomplete.

| Mean across complete pairs 02–04 | Baseline A | Adaptive B |
|---|---:|---:|
| CPU package energy (J) | 1,179.86 | 856.46 |
| Elapsed time (s) | 148.53 | 107.70 |
| Sampled peak working set (MiB) | 1,394.58 | 1,394.29 |
| Input / output tokens | 5,000.67 / 232.00 | 3,304.00 / 209.67 |

Each policy mean uses the three measurements in [the matched pairs](../reduced.json). The relative energy change is 100 × (mean B / mean A − 1) = −27.41%. Package energy includes background CPU activity and excludes setup and warm-up. 01A lacked a valid counter increment and 05B lacks a resource record. Neither contributes a zero. 01B and 05A remain unpaired. The [validation pilot logs](pilot-resources.jsonl) retain both pilot runs separately from the held-out comparison.

Only five cases were attempted against a minimum of 20. Brute force and web were absent. The three pairs also lacked denial of service. All eight completed investigations abstained, leaving decision coverage at zero. H2 is inconclusive because the observations cannot establish quality preservation. All 92 citations from A and 125 from B resolved. The eight available reports have no completed human factual audit. The unsupported-claim rate remains unknown.

## H3 · Adaptive allocation of effort (secondary)

Adaptive B requested additional evidence on 0/3 observed RF errors and 0/1 correct RF predictions. Baseline A requested additional evidence on 0/2 errors and 0/2 correct predictions. The controller recorded zero eligible follow-ups in all eight completed investigations. The two interrupted histories are unknown. H3 is inconclusive.


## Controlled explanation outage

The [matched comparison](results/comparison.json) and [structural validation](results/validation.json) were attached after the reduced scores were sealed. The diagnostic field in the original score export predates this attachment. Control 01B and the diagnostic returned identical inspection, detection and retrieval evidence. Both withheld classification. The diagnostic recorded two failed explanation calls, including a single permitted retry. It declared the missing tool, changed completion status to incomplete and omitted the control's attribution claim. All 28 citations resolved within the diagnostic run. The retry was the only permitted action. This case demonstrates controller enforcement and cannot establish independent model recognition.

The four files in `results/` are byte-for-byte copies of the verified exports. The diagnostic contributes no observations to H1, H2 or H3. Review packets, the audit key and the working spreadsheet remain private.
