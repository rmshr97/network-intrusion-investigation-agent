# Energy and evidence in local network intrusion investigation

**NetsLab-5GORAN-IDD · PhD entrance exercise · December 2026**<br>
[Project repository](https://github.com/rmshr97/network-intrusion-investigation-agent) · Access unconfirmed · Video link pending

**Abstract.** Can an agent spend less energy investigating traffic without degrading its decisions or justifications? A frozen Random Forest (RF) reached 77.98% accuracy and 67.71% macro F1 on 213,679 held-out records. We then compared two local investigation policies. Computational and submission-time constraints curtailed the intended 20-case evaluation to five attempted cases. Only three had complete paired measurements. The adaptive policy used 27.41% less CPU package energy on those pairs. All eight completed investigations abstained. Lower measured cost therefore came with no demonstrated ability to deliver a definite decision.

### 1 · Question and hypotheses

A flow can resemble an attack for legitimate reasons. We treated investigation as a sequence of decisions about what evidence to obtain and when to withhold judgement. Here metacognition means explicit monitoring of gaps, contradictions and remaining resources [4–6].

- **H2, primary.** Progressive disclosure reduces mean energy per attempted investigation compared with a conventional tool-using agent while preserving detection and justification quality within predefined tolerances.
- **H3.** The adaptive agent requests additional evidence more frequently on RF errors than on correct RF predictions.
- **H1, secondary.** As Random Forest trees disagree more, the detector is more likely to misclassify a record. We moved H1 last after validation, retaining its original direction and measure.

### Data and leakage controls

The local version 4 cache of NetsLab-5GORAN-IDD [1] contained 1,723,817 network rows. We removed 83,635 exact copies and retained conflicting observations. The five targets were benign, denial of service, probe, brute force and web. DoS and DDoS share mechanisms and one flow cannot show coordination across hosts. We merged them and retained original categories and subtypes for analysis. The labels identify experimental scenarios. We excluded radio data because the network records lacked a verified event clock and device mapping.

| Partition · seed 42 | Rows | Linked groups | Benign | DoS | Probe | Brute force | Web |
|---|---:|---:|---:|---:|---:|---:|---:|
| Training | 1,212,824 | 13,500 | 61,446 | 726,760 | 127,497 | 19,976 | 277,145 |
| Validation | 213,679 | 95,291 | 13,300 | 163,015 | 27,898 | 4,295 | 5,171 |
| Test | 213,679 | 95,281 | 13,300 | 163,014 | 27,898 | 4,295 | 5,172 |

Shared UIDs, identical predictors or bidirectional five-tuples linked records transitively. Seven checks found no overlap in these keys, components, exact rows, record IDs or transformed vectors. Yet 2,434 address pairs recurred, and session boundaries were unknown. One component held 90.48% of training rows. Web fell from 22.85% of training to 2.42% of validation. UDP rose from 1.52% to 74.52% of DoS records. This split tests distribution shift within one testbed.

## 2 · How an investigation works

```text
  Opaque case ──► Controller ──── evidence view A or B ───► Qwen
                      ▲  │                                  │
                      │  └─ dispatch ◄── action + arguments ┘
                      │        │
                      │        ▼
                      │    Inspect · Detect → Explain · Retrieve
                      └──────────── evidence ledger ◄───────┘

  Controller checks gaps, contradictions, alternatives and budget
       ├─ pursue another eligible question
       └─ endorse, abstain or mark incomplete → report + trace
```

**Figure 1.** The model chooses permitted actions in a ReAct-inspired loop [4]. The controller supplies the next evidence view, enforces the limits and renders claims from recorded results. Explanation requires a detector receipt. The other tools can run in different orders.

| Mandatory tool | Evidence and checks |
|---|---|
| Traffic inspection | Compare observed values with 61,446 benign training records. Use protocol-specific statistics at support ≥100, otherwise disclose the global fallback. |
| RF detection | Return the raw five scores, winner, votes, release ID and supplementary attack score. |
| Local explanation | Sum tree-path-dependent SHAP effects by input [3]. The baseline plus signed effects must reconstruct the raw winning score within 10⁻⁸. Attribution describes the model’s response to an input. |
| Offline retrieval | BM25 ranks 22 passages by query, including seven MITRE ATT&CK entries. Each passage has a stable ID, source and locator. Evaluator labels and selection reasons are excluded. |

**Decision rule.** A exposes standard comparisons, all feature effects and requested passages. B presents compact comparisons, extreme contributions, prioritised excerpts, gaps and alternatives. Both retain full receipts. A missing comparison or competing explanation can justify targeted inspection or another search. The controller can endorse the RF lead or withhold it. It cannot choose a different class. Missing mandatory evidence makes the investigation incomplete. Sufficiently documented but unresolved cases go to analyst review. Disagreement never controls escalation.

**What would corroborate a lead?** A flood requires rate and service-impact evidence beyond transient demand [9,11,13]. A probe requires a pattern across destinations or ports [8,14]. Brute force requires authentication records [10,15]. HTTP metadata cannot identify an injection payload [12]. A busy service, a failed connection or a legitimate scanner can produce similar observations.

**Local execution.** Qwen2.5-1.5B-Instruct [16] ran in llama.cpp b13550 on a Windows x64 Core i5-10310U with 15.71 GiB RAM, four CPU threads and no GPU. Both policies used one slot, 4,096 context tokens, greedy schema-constrained output, seed 42 and up to 256 generated tokens per call. Limits were 11 model calls, eight tool attempts, 32,768 combined tokens, 600 seconds and one retry per failed action type.

## 3 · Detector selection and independent test

Fourteen fields cover protocol, connection state, duration, directional traffic counts and HTTP or file observations. We excluded identifiers, addresses, ports, labels, service, history, missed bytes and numeric protocol to limit collection shortcuts and redundancy. Training medians, modes and one-hot encoding yielded 31 inputs.

**Selection.** We compared ten fits on one validation split. At 50 trees, moving from inverse-frequency to uniform weights raised macro F1 from 42.78% to 62.11%. Doubling the uniform forest to 100 trees gave 54.52%. Depth 25 gave 46.08%. We then increased the minimum leaf size. Selection prioritised macro F1, accuracy and performance beyond UDP, independently of H1.

| Minimum leaf size | Validation accuracy | Macro F1 | Missed attacks | Probe recall |
|---|---:|---:|---:|---:|
| 50 · selected | 75.90% | 64.28% | 32,268 | 31.77% |
| 100 | 75.66% | 60.51% | 28,333 | 16.71% |

The selected RF [2] used 50 bootstrap trees, depth 15, uniform weights, Gini splits, square-root feature sampling and seed 42. Fitting took 101.03 s. The forest occupied 3.71 MiB and median warmed prediction took 5.30 ms. Training accuracy of 96.46% exceeded validation by 20.56 percentage points. Repeated reuse of one split and seed limits the selection evidence.

### Held-out confusion matrix and class metrics

Rows are true scenarios. The first five numeric columns are prediction counts. P, R and F1 are percentages. The winner maximises the average raw tree score.

| Scenario | Benign | DoS | Probe | Brute | Web | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Benign | 11,441 | 1,621 | 1 | 229 | 8 | 25.84 | 86.02 | 39.74 |
| DoS | 26,468 | 134,255 | 5 | 2,277 | 9 | 92.19 | 82.36 | 87.00 |
| Probe | 4,340 | 9,379 | 13,917 | 48 | 214 | 99.91 | 49.89 | 66.54 |
| Brute force | 1,301 | 249 | 6 | 2,737 | 2 | 51.32 | 63.73 | 56.86 |
| Web | 726 | 120 | 1 | 42 | 4,283 | 94.84 | 82.81 | 88.42 |

The RF matched 166,633/213,679 scenarios (77.98%). Macro precision, recall and F1 were 72.82%, 72.96% and 67.71%. False alarms affected 13.98% of benign rows. The RF called 32,835/200,379 attack rows benign. DoS dominated the test set. Accuracy outside UDP was 67.87%. Despite high web F1, 257/278 SQL injection and 624/674 XSS records were wrong.

**Binary calibration.** Five component-separated validation folds reduced Brier error from 0.11326 to 0.03540 using a sigmoid on the log odds of one minus the benign score. A 0.50 cutoff flagged 60.71% of benign validation cases. The final map fitted on all validation rows reduced test Brier from 0.10700 to 0.03652 and ten-bin calibration error from 21.95% to 1.58%. AUROC stayed at 0.89656. The score supplies context without a threshold or a change to the raw explanation target.

## 4 · Paired energy, quality and investigative effort

**Scope deviation.** The frozen schedule reserved 40 distinct components, four RF errors and four correct predictions per class. Selection favoured a narrow top-two gap on the first draw, then seeded draws and seeded order. Policies alternated AB and BA. Computational and submission-time constraints curtailed the intended 20-case evaluation to the first five cases. **The minimum of 20 cases and coverage of every attack class were unmet.** No replacement cases were added.

| Case | Scenario | RF lead | A, package J | B, package J | B − A, J |
|---|---|---|---:|---:|---:|
| 01 | Benign | DoS | Interrupted | 810.08 | — |
| 02 | Benign | DoS | 1,200.24 | 827.09 | −373.15 |
| 03 | Probe | Web | 1,186.74 | 934.36 | −252.38 |
| 04 | Benign | Benign | 1,152.60 | 807.93 | −344.67 |
| 05 | DoS | DoS | 1,209.31 | Interrupted | — |

The RF agreed on 2/5 cases. Brute force and web were absent as true classes. The three complete pairs also lack DoS. A Windows EMI counter measured CPU package energy from submission through validation [7]. Slot 01A stopped before the first model return and lacked a valid counter increment. Slot 05B ended mid-call without a resource record. Both remain in quality denominators. Neither missing energy value was imputed.

| Outcome | Baseline A | Adaptive B |
|---|---:|---:|
| Completed with four tools / assigned | 4/5 | 4/5 |
| Completed abstentions / incomplete | 4 / 1 | 4 / 1 |
| Coverage and exact or binary accuracy | 0/5 | 0/5 |
| Benign false alarms | 0/3 | 0/3 |
| Resolved / emitted references | 92/92 | 125/125 |
| Mean energy, complete pairs | 1,179.86 J | 856.46 J |
| Mean latency, complete pairs | 148.53 s | 107.70 s |
| Mean input / output tokens | 5,000.67 / 232.00 | 3,304.00 / 209.67 |
| Mean model / tool calls | 4 / 4 | 4 / 4 |
| Mean sampled peak memory | 1,394.58 MiB | 1,394.29 MiB |

**H2 is inconclusive.** On 02–04, B used 323.40 J less on average (27.41%, paired SD 63.13 J) and took 40.84 s less (27.49%). The rule required complete energy and at most five percentage points of loss in accuracy, macro F1 or coverage, or rise in false alarms or unsupported claims. Tool completion and reference resolution could not decline. Undecided attempts count as misses. Zero coverage leaves decided accuracy undefined. Missing classes prevent five-class macro F1. No false alarms with no decisions gives no evidence of discrimination.

**H3 is inconclusive.** B requested extra evidence on 0/3 observed RF errors and 0/1 observed successes. A requested on 0/2 and 0/2. Both interrupted histories remain unknown. On common cases each requested on 0/2 errors and 0/1 success. With no requests, acquisition benefit and revision rates cannot be assessed.

## 5 · Evidence quality, disagreement and conclusions

### What the agent withheld in case 02B

The first complete pair began with B. Inspection found eight outbound and fourteen inbound TCP packets, 416 and 728 IP bytes, and zero application bytes in either direction. Both packet counts lay within the benign TCP 5th–95th percentile range. The model searched for HTTP service exhaustion, then invoked the detector and explanation. DoS led at 0.504 and the sigmoid attack score was 0.937. Duration contributed −0.127 to the raw DoS score and zero destination bytes contributed +0.048. An ordinary connection with little payload remained plausible. No timing series or service-health evidence established disruption.

The report withheld judgement. The retrieved service-exhaustion passage gave general context [13], yet the final report said no directly relevant guidance was available. That tension merits human review. All 31 references resolved. Replay checked provenance and numerical consistency. Factual support requires a separate judgement. Across both policies no RF error was corrected and no correct lead was wrongly overturned. Abstaining also withheld correct leads.

**Missing checks.** No verified Stage 15 export, completed human worksheet or Stage 14 outage result was available. Agent figures use the previously checked slot records. Unsupported-claim rate would divide contradicted plus insufficiently supported atomic facts by all audited checkable facts, including uncited ones. That rate and abstention necessity remain unknown. The proposed explanation outage on 01B cannot establish any behaviour until observed. Neither interruption substitutes for it.

### H1 · Do errors increase with tree disagreement?

Disagreement is one minus the largest hard-vote share among 50 trees. We used all 213,679 test rows, including the five agent cases. Each block below represents about one percentage point of classification error.

```text
Disagreement     Error rate                       Errors / records
0                █                         1.26%     147 /  11,655
(0, 0.25]        █████████████████████████ 24.76%  25,327 / 102,306
> 0.25           ██████████████████████    21.63%  21,572 /  99,718
```

**Figure 2.** Held-out error by prespecified vote band. The high-minus-zero difference was +20.37 points, or +27.42 with equal total weight per component. All 37 unanimous probe records were wrong versus none of 7,672 unanimous DoS records. The intermediate peak contradicts a steady increase. Component-adjusted intervals and held-out error AUROC were unavailable.

Validation also peaked in the middle in eight of ten fits. The selected forest gave 0.63%, 29.98% and 22.18% error (+21.55 points high minus zero), with error AUROC 0.3796. **H1 has mixed support.** Its endpoint direction held, but disagreement was an unreliable ranking signal.

**Conclusion.** Three matched observations suggest lower energy with shorter prompts. They cannot separate compression, routing and order effects. Both policies withheld every completed judgement. The data therefore establish neither preserved decision quality nor preferential effort on errors. Broader class coverage, independent sessions and factual review are needed before deployment claims.

## References

1. F. Abed Zadeh, A. Civciss, V. Ravihansa, C. Sandeepa and M. Liyanage, “Descriptor: 5G Open Radio Access Network Multi-Modal Intrusion Detection Dataset (NetsLab-5GORAN-IDD),” *IEEE Data Descriptions*, vol. 2, pp. 348–357, 2025. [DOI](https://doi.org/10.1109/IEEEDATA.2025.3614167) · [Kaggle dataset](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd).
2. L. Breiman, “Random Forests,” *Machine Learning*, 45, 5–32, 2001. [DOI](https://doi.org/10.1023/A:1010933404324).
3. S. M. Lundberg and S.-I. Lee, “A Unified Approach to Interpreting Model Predictions,” *NeurIPS*, 2017. [Paper](https://papers.nips.cc/paper/7062-a-unified-approach-to-interpreting-model-predictions).
4. S. Yao et al., “ReAct: Synergizing Reasoning and Acting in Language Models,” *ICLR*, 2023. [Paper](https://arxiv.org/abs/2210.03629).
5. T. O. Nelson and L. Narens, “Metamemory: A Theoretical Framework and New Findings,” *Psychology of Learning and Motivation*, vol. 26, pp. 125–173, 1990. [DOI](https://doi.org/10.1016/S0079-7421(08)60053-5). Conceptual motivation for monitoring and control.
6. A. Jacovi and Y. Goldberg, “Towards Faithfully Interpretable NLP Systems: How Should We Define and Evaluate Faithfulness?” *ACL*, 2020. [Paper](https://aclanthology.org/2020.acl-main.386/).
7. CodeCarbon, “Methodology,” documentation v3.3. [Documentation](https://docs.codecarbon.io/3.3/explanation/methodology/).
8. NIST CSRC, [Port scanning](https://csrc.nist.gov/glossary/term/port_scanning), glossary.
9. NIST CSRC, [Distributed denial of service](https://csrc.nist.gov/glossary/term/distributed_denial_of_service), glossary.
10. OWASP, [Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html), Protect Against Automated Attacks.
11. RFC Editor, [RFC 4732 · Internet Denial-of-Service Considerations](https://www.rfc-editor.org/rfc/rfc4732.html).
12. OWASP, [SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection), Overview.
13. MITRE ATT&CK, [Network Denial of Service](https://attack.mitre.org/techniques/T1498/), [Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) and [Service Exhaustion Flood](https://attack.mitre.org/techniques/T1499/002/).
14. MITRE ATT&CK, [Network Service Discovery T1046](https://attack.mitre.org/techniques/T1046/) with [strategy DET0376](https://attack.mitre.org/detectionstrategies/DET0376/) and [Active Scanning](https://attack.mitre.org/techniques/T1595/).
15. MITRE ATT&CK, [Brute Force](https://attack.mitre.org/techniques/T1110/) and [Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/).
16. Qwen Team. [Qwen2.5-1.5B-Instruct-GGUF](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF), Apache-2.0. [Pinned Q5_K_M weights](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/dd26da440ef0330c47919d1ecae0966d24022222/qwen2.5-1.5b-instruct-q5_k_m.gguf), 1.54B parameters, 1.29 GB. [llama.cpp b13550](https://github.com/ggml-org/llama.cpp/releases/tag/b13550), MIT.
17. [CodeCarbon 3.3.3](https://pypi.org/project/codecarbon/3.3.3/), Windows EMI reader. The recorded channel was RAPL_Package0_PKG.

## Appendix A · Reproducibility and evidence

**Bound records.** The network CSV SHA-256 was `656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9`. The cache header matched the supplied metadata. The release mapping was not independently verified. The 26 input fields reduced to 14 predictors. There were 4,215 predictor vectors with conflicting mapped classes.

| Artifact | Identifier |
|---|---|
| RF | `rf-00f4367e59de22ca43c75434` |
| Release | `freeze-aa10fa1c79d376a0e80c6936` |
| BM25 index | `kb-6edc95de99c85d6ec6391db6` |
| Frozen design | `stage12-e626459d5c94fcc096660c69` |
| Approved deviation | `reduced.json`, first ten scheduled attempts |
| Sample 02B | `261136e1937161f46b7a56787fbba087` |
| Investigation | `d86c47801c374a979e07dec3aaef2f1d` |

**Evidence chain.** The recorded 02B calls ended in 002 (inspect), 004 (retrieve), 006 (detect) and 008 (explain). Claims C04–07 cite `OBS-04213d5501a3ee6c58125711`. C15 cites `DET-760c7faba6e291943c4891de`. C16 cites `EXP-ff8bc314455adecd7b534e2f`. C17 cites `mitre-t1499-002-5b0ace2e605d32b3` from `KNW-b4e6198c4a6f6b9824ec4cd5`. All four calls were live at collection. The trace stores arguments, timestamps, status, duration and returned evidence. No cache hits were recorded for 02B.

**Measurement.** The common pairs ran on mains in one warm session after excluded synthetic warm-ups. Call starts, results and cache origins were logged under investigation and call IDs. The CPU package counter [17] includes background activity and excludes other device domains, setup and training. Peak memory sums concurrent driver, server and tool working sets sampled every 200 ms. Shared pages may count twice and peaks may be missed. B ran first twice and A once. There were no scored repeats. The measured latency difference was −40.84 s (paired SD 7.53 s). The three-case subset is descriptive. No per-request energy can be isolated.

**Validation detail.** Macro precision, recall and F1 were 72.35%, 70.46% and 64.28%. The table gives validation confusion counts by true row and per-class precision, recall and F1 in percent. Test support and results appear in Sections 1 and 3.

| Scenario | Benign | DoS | Probe | Brute | Web | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Benign | 11,841 | 1,223 | 3 | 220 | 13 | 26.84 | 89.03 | 41.25 |
| DoS | 26,289 | 134,341 | 5 | 2,370 | 10 | 89.18 | 82.41 | 85.66 |
| Probe | 4,070 | 14,697 | 8,864 | 66 | 201 | 99.89 | 31.77 | 48.21 |
| Brute force | 1,271 | 242 | 2 | 2,780 | 0 | 50.74 | 64.73 | 56.89 |
| Web | 638 | 129 | 0 | 43 | 4,361 | 95.11 | 84.34 | 89.40 |

**Reproduction boundary.** README.md describes the CPython 3.14.7 workflow. DEMO.md covers the recorded replay. The sample under `submission/02B/` includes its evidence and hashes. The held-out `submission/resource-log.json` retains the interruptions and original readings. The pilot log is separate. No full-batch receipt exists. Private collection checks require the original inputs. The submission excludes datasets, private notes, environments and weights.
