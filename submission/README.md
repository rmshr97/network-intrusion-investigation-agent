# Submission evidence

[Two-minute silent replay and timing guide](../DEMO.md) · [Replay script](replay.py)

## Evidence

02B is the first completed investigation in the first fully measured pair. The [incident report](02B/incident.md), [assessment](02B/assessment.json), [claims](02B/claims.json), [execution trace with returned evidence](02B/trace.jsonl), [validation](02B/validation.json) and [resources](02B/resources.json) are byte-for-byte copies from the original collection. Their [SHA-256 values](02B/sha256.json) were checked against the slot receipt. The preview verifies those bytes. The assessment abstained despite a preliminary denial-of-service score of 0.504. The validator resolved 31 of 31 references. Human factual review remains pending.

## Comparison

The [held-out log](resource-log.json) preserves the original resource objects, including the raw Windows EMI counter readings, with selected fields from the attempt receipts, summaries and validation records. The file comes directly from Stage 13. The later scoring export was unavailable.

| Mean across 02–04 | A baseline | B adaptive |
|---|---:|---:|
| CPU package energy (J) | 1,179.86 | 856.46 |
| Elapsed time (s) | 148.53 | 107.70 |
| Sampled peak working set (MiB) | 1,394.58 | 1,394.29 |
| Input / output tokens | 5,000.67 / 232.00 | 3,304.00 / 209.67 |

For each policy, average the three measurements in [the approved pairs](../reduced.json). The relative energy change is 100 × (mean B / mean A − 1) = −27.41%. Package energy includes background CPU activity and excludes setup and warm-up. 01A lost the counter and 05B lacks a resource record. Neither contributes a zero. 01B and 05A remain unpaired. The [validation pilot logs](pilot-resources.jsonl) retain both pilot runs separately from the held-out comparison.

Only five cases were attempted against a minimum of 20. Brute force and web were absent. The three pairs also lacked denial of service. All eight completed investigations abstained, leaving decision coverage at zero. These measurements cannot establish that B preserved quality.

## Detector results

[Validation sweep](validation.md) · [Held-out detector metrics](detector-test.json). The full detector test covers 213,679 rows. The 40-case RF subset in the metrics file describes the original schedule. Only the first five cases reached the agent comparison.
