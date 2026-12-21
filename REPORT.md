# Metacognitive Regulation of Computational Resources in Evidence-Based Network Intrusion Investigation

**Rahul Mishra · NetsLab-5GORAN-IDD · December 2026**<br>
[Project repository](https://github.com/rmshr97/network-intrusion-investigation-agent) · [Recorded investigation](https://github.com/rmshr97/network-intrusion-investigation-agent/tree/main/submission/02B)

**Abstract.** We compared two local investigation policies using the same Random Forest (RF), which achieved 77.98% accuracy and 67.71% macro F1 on 213,679 held-out records. Five cases reached evaluation, below the minimum of 20. Adaptive B used 27.41% less CPU package energy than baseline A on three complete pairs. All eight completed investigations abstained. None offered an opportunity for further evidence requests. A separate explanation outage triggered an incomplete report without attribution claims. Decision quality remains unresolved.

### 1 · Question and hypotheses

A flow can resemble an attack for legitimate reasons. We treated investigation as a sequence of decisions about what evidence to obtain and when to withhold judgement. Here metacognition means explicit monitoring of gaps, contradictions and remaining resources [4–6].

- **H2 · Energy and quality (primary).** Progressive disclosure reduces mean energy per attempted investigation compared with a conventional tool-using agent while preserving detection and justification quality within predefined tolerances.
- **H3 · Additional evidence requests.** The adaptive agent requests additional evidence more frequently on RF errors than on correct RF predictions.
- **H1 · Tree disagreement and RF error (secondary).** As Random Forest trees disagree more, the detector is more likely to misclassify a record. Validation motivated its secondary status. The original measure and direction were retained.

### Data and leakage controls

The local version 4 cache of NetsLab-5GORAN-IDD [1] contained 1,723,817 network rows. We removed 83,635 exact copies and retained conflicting observations. The five targets were benign, denial of service, probe, brute force and web. DoS and DDoS share mechanisms and one flow cannot show coordination across hosts. We merged them and retained original categories and subtypes for analysis. The labels identify experimental scenarios. We excluded radio data because the network records lacked a verified event clock and device mapping.

| Partition · seed 42 | Rows | Linked groups | Benign | DoS | Probe | Brute force | Web |
|---|---:|---:|---:|---:|---:|---:|---:|
| Training | 1,212,824 | 13,500 | 61,446 | 726,760 | 127,497 | 19,976 | 277,145 |
| Validation | 213,679 | 95,291 | 13,300 | 163,015 | 27,898 | 4,295 | 5,171 |
| Test | 213,679 | 95,281 | 13,300 | 163,014 | 27,898 | 4,295 | 5,172 |

Shared UIDs, identical predictors or bidirectional five-tuples linked records transitively. Seven checks found no overlap in these keys, components, exact rows, record IDs or transformed vectors. Yet 2,434 address pairs recurred, and session boundaries were unknown. One component held 90.48% of training rows. Web fell from 22.85% of training to 2.42% of validation. UDP rose from 1.52% to 74.52% of DoS records. This split tests distribution shift within one testbed.

## 2 · How an investigation works

![Investigation architecture and separation of evaluation labels](figures/architecture.svg)

**Figure 1.** The model chooses permitted actions in a ReAct-inspired loop [4]. The controller supplies the next evidence view, enforces the limits and renders claims from recorded results. Explanation requires a detector receipt. The other tools can run in different orders.

| Mandatory tool | Evidence and checks |
|---|---|
| Traffic inspection | Compare observed values with 61,446 benign training records. Use protocol-specific statistics at support ≥100, otherwise disclose the global fallback. |
| RF detection | Return the raw five scores, winner, votes, release ID and supplementary attack score. |
| Local explanation | Sum tree-path-dependent SHAP effects by input [3]. The baseline plus signed effects must reconstruct the raw winning score within 10⁻⁸. Attribution describes the model’s response to an input. |
| Offline retrieval | BM25 ranks 22 passages by query, including seven MITRE ATT&CK entries. Each passage has a stable ID, source and locator. Evaluator labels and selection reasons are excluded. |

**Decision rule.** Baseline A exposes standard comparisons, all feature effects and requested passages. Adaptive B uses progressive disclosure. It presents compact comparisons, extreme contributions, prioritised excerpts, gaps and alternatives. Both retain full receipts. A missing comparison or competing explanation can justify targeted inspection or another search. The controller can endorse the RF lead or withhold it. It cannot choose a different class. Missing mandatory evidence makes the investigation incomplete. Sufficiently documented but unresolved cases go to analyst review. Disagreement never controls escalation.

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

**Score reliability.** The five-class Brier score was 0.4172 and the top-score expected calibration error was 22.27%. These measure different outcomes from binary attack detection.

**Binary calibration.** Five component-separated validation folds reduced Brier error from 0.11326 to 0.03540 using a sigmoid on the log odds of one minus the benign score. A 0.50 cutoff flagged 60.71% of benign validation cases. The final map fitted on all validation rows reduced test Brier from 0.10700 to 0.03652 and ten-bin calibration error from 21.95% to 1.58%. AUROC stayed at 0.89656. The score supplies context without a threshold or a change to the raw explanation target.

## 4 · H2 · Energy and quality

**Scope deviation.** The schedule covered 40 distinct components, with four RF errors and four correct RF predictions per class. Selection prioritised the smallest top-two score gap on the first draw in each group, followed by seeded draws and ordering. Policies alternated AB and BA. Computational constraints limited evaluation to the first five cases. **The minimum of 20 cases and coverage of all attack classes were unmet.**

![H2 · CPU package energy for baseline A and adaptive B, complete pairs 02–04](figures/energy.svg)

**Figure 2 · H2.** Each pair compares the same observation under both policies. Cases 01 and 05 each yielded only one valid reading, 810.08 J for 01B and 1,209.31 J for 05A. These readings are excluded from the bars and all paired means.

The RF matched 2/5 scenario labels and 3/5 binary outcomes. Brute force and web were absent. The complete pairs also lack DoS. Windows EMI measured CPU package energy from case submission through structural validation [17]. Slot 01A lacked a valid counter increment and 05B ended mid-call without a resource record. Both count towards quality. Missing energy was never imputed.

| H2 · Outcome | Baseline A | Adaptive B |
|---|---:|---:|
| Completed with four tools / assigned | 4/5 | 4/5 |
| Completed abstentions / incomplete | 4 / 1 | 4 / 1 |
| Coverage and exact or binary accuracy | 0/5 | 0/5 |
| Benign false alarms | 0/3 | 0/3 |
| Resolved / emitted references | 92/92 | 125/125 |
| Mean CPU package energy, complete pairs | 1,179.86 J | 856.46 J |
| Mean latency, complete pairs | 148.53 s | 107.70 s |
| Mean input / output tokens | 5,000.67 / 232.00 | 3,304.00 / 209.67 |
| Mean model time, complete pairs | 140.16 s | 99.24 s |
| Mean model / tool calls | 4 / 4 | 4 / 4 |
| Mean sampled peak memory | 1,394.58 MiB | 1,394.29 MiB |

**H2 quality criteria.** Complete energy measurements were required. Accuracy, macro F1 and coverage could each fall by at most five percentage points. False alarm and unsupported-claim rates could each rise by at most five points. Tool completion and citation resolution could not decline. Undecided attempts counted as misses.

**H2 is inconclusive.** Across pairs 02–04, B used 323.40 J less on average (27.41%, paired SD 63.13 J) and took 40.84 s less (27.49%). Input tokens fell 33.93% with unchanged call counts. Zero coverage leaves accuracy among definite decisions undefined. Missing classes preclude five-class macro F1. Factual support was unaudited.

## 5 · H3 · Additional evidence requests

**H3 measure.** We compared how often adaptive B requested additional evidence on RF errors and correct RF predictions. Denied requests counted. Mandatory calls, duplicates, cache hits and retries were excluded.

**H3 is inconclusive.** No completed investigation offered an eligible follow-up. B made additional requests on 0/3 observed errors and 0/1 correct prediction. Baseline A recorded 0/2 in each group. Both interrupted histories are unknown. For B, the request rate on correct predictions could therefore range from 0% to 50%. The experiment cannot distinguish reluctance to investigate from lack of opportunity.

### H2 and H3 · Outcomes for all five attempted cases

| Case | Scenario | RF lead | Baseline A | Adaptive B |
|---|---|---|---|---|
| 01 | Benign | DoS | Interrupted | Abstained |
| 02 | Benign | DoS | Abstained | Abstained |
| 03 | Probe | Web | Abstained | Abstained |
| 04 | Benign | Benign | Abstained | Abstained |
| 05 | DoS | DoS | Abstained | Interrupted |

### Evidence sufficiency in case 02B

In 02B, both TCP packet counts (eight outbound, fourteen inbound) fell within the benign 5th–95th percentile range. Neither direction carried application bytes. DoS led at 0.504 and the calibrated attack score was 0.937. Duration contributed −0.127 to the DoS score and zero destination bytes contributed +0.048. An ordinary connection remained plausible. The record lacked sustained rate and service-impact evidence.

All 31 references resolved. The report said no directly relevant guidance was available despite retrieving a service-exhaustion passage [13]. A reviewer would need to assess its relevance to this particular flow.

### Controlled explanation outage · 01B

We repeated 01B separately with explanation disabled. Inspection, retrieval and detector results matched the intact run, including the raw DoS score (0.602) and calibrated attack score (0.992). The first explanation call and its single retry failed. Both runs withheld classification. The intact run completed with one attribution claim. The diagnostic stopped at the retry limit, marked the report incomplete, identified the missing explanation and omitted all attribution claims. All 28 citations resolved to evidence from this run.

The controller allowed only a retry after the first failure. This demonstrates enforcement of evidence requirements. Independent recognition by the model cannot be inferred. The diagnostic is excluded from all hypothesis tests.

**Audit limits.** Eight reports awaited human review and two were missing. Citation resolution checks traceability. The unsupported-claim rate and necessity of abstention remain unknown.

## 6 · H1 · Tree disagreement and RF error

**H1, secondary.** Disagreement is one minus the largest hard-vote share among 50 trees. The class decision uses mean tree probabilities, so it can differ from the hard-vote winner. We analysed all 213,679 held-out records, including the five attempted agent cases. Equal-component weighting gives each linked group total weight one.

![H1 · Held-out RF error by tree disagreement, by record and by component](figures/disagreement.svg)

**Figure 3 · H1.** Whiskers show 95% intervals for record-level error, adjusted for linked components. Error was 20.37 percentage points higher above 0.25 disagreement than at unanimity (95% CI 6.86 to 33.89). The difference was 27.42 points with equal component weight. The intermediate band had the highest error under both weighting schemes.

**H1 lacked consistent support.** The endpoint contrast followed the hypothesis, but error did not rise monotonically. Using disagreement to rank RF errors gave a held-out AUROC of 0.4612 by record and 0.4953 with equal component weight. An AUROC of 0.5 corresponds to chance ranking. Validation error also peaked in the middle in eight of ten fits. For the selected forest, the three validation rates were 0.63%, 29.98% and 22.18% (error AUROC 0.3796).

### Implications for investigation

Escalating only the highest band would have overlooked 25,327 errors in the middle band. Even unanimous votes had different meanings across scenarios. The RF misclassified all 37 unanimous probe records and correctly classified all 7,672 unanimous DoS records.

**Conclusion.** The paired energy reduction coincided with shorter inputs and less model time. Three pairs cannot isolate prompt length, policy or order effects. Both policies withheld every completed judgement. The outage showed that the controller could suppress unsupported attribution. Whether adaptive investigation preserves decision quality or targets errors remains unresolved. Disagreement remains supplementary to evidence sufficiency, contradictions and competing explanations.

## References

1. F. Abed Zadeh, A. Civciss, V. Ravihansa, C. Sandeepa and M. Liyanage, “Descriptor: 5G Open Radio Access Network Multi-Modal Intrusion Detection Dataset (NetsLab-5GORAN-IDD),” *IEEE Data Descriptions*, vol. 2, pp. 348–357, 2025. [DOI](https://doi.org/10.1109/IEEEDATA.2025.3614167) · [Kaggle dataset](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd).
2. L. Breiman, “Random Forests,” *Machine Learning*, 45, 5–32, 2001. [DOI](https://doi.org/10.1023/A:1010933404324).
3. S. M. Lundberg and S.-I. Lee, “A Unified Approach to Interpreting Model Predictions,” *NeurIPS*, 2017. [Paper](https://papers.nips.cc/paper/7062-a-unified-approach-to-interpreting-model-predictions).
4. S. Yao et al., “ReAct: Synergizing Reasoning and Acting in Language Models,” *ICLR*, 2023. [Paper](https://arxiv.org/abs/2210.03629).
5. T. O. Nelson and L. Narens, “Metamemory: A Theoretical Framework and New Findings,” *Psychology of Learning and Motivation*, vol. 26, pp. 125–173, 1990. [DOI](https://doi.org/10.1016/S0079-7421%2808%2960053-5). Conceptual motivation for monitoring and control.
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

**Bound records.** The network CSV SHA-256 was `656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9`. The supplied metadata lists the [dataset DOI](https://doi.org/10.34740/kaggle/dsv/12757426) and [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The cache header matched the supplied metadata. The release mapping was not independently verified. The 26 input fields reduced to 14 predictors. There were 4,215 predictor vectors with conflicting mapped classes.

| Artifact | Identifier |
|---|---|
| RF | `rf-00f4367e59de22ca43c75434` |
| Release | `freeze-aa10fa1c79d376a0e80c6936` |
| BM25 index | `kb-6edc95de99c85d6ec6391db6` |
| Frozen design | `stage12-e626459d5c94fcc096660c69` |
| Evaluation scope | `reduced.json`, first ten scheduled attempts |
| Sample 02B | `261136e1937161f46b7a56787fbba087` |
| Investigation | `d86c47801c374a979e07dec3aaef2f1d` |

**Evidence chain.** The recorded 02B calls ended in 002 (inspect), 004 (retrieve), 006 (detect) and 008 (explain). Claims C04–07 cite `OBS-04213d5501a3ee6c58125711`. C15 cites `DET-760c7faba6e291943c4891de`. C16 cites `EXP-ff8bc314455adecd7b534e2f`. C17 cites `mitre-t1499-002-5b0ace2e605d32b3` from `KNW-b4e6198c4a6f6b9824ec4cd5`. All four calls were live at collection. The trace stores arguments, timestamps, status, duration and returned evidence. No cache hits were recorded for 02B.

**H2 measurement.** The three complete pairs ran on mains in one warm session after excluded synthetic warm-ups. Call starts, results and cache origins were logged under investigation and call IDs. The CPU package counter [7,17] includes background activity and excludes other device domains, setup and training. Peak memory sums concurrent driver, server and tool working sets sampled every 200 ms. Shared pages may count twice and peaks may be missed. B used 252.38 J less in the single AB pair and 358.91 J less on average in the two BA pairs. Cases differed by order. There were no scored repeats or per-request energy measurements.

**Validation detail.** Macro precision, recall and F1 were 72.35%, 70.46% and 64.28%. The table gives validation confusion counts by true row and per-class precision, recall and F1 in percent. Test support and results appear in Sections 1 and 3.

| Scenario | Benign | DoS | Probe | Brute | Web | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Benign | 11,841 | 1,223 | 3 | 220 | 13 | 26.84 | 89.03 | 41.25 |
| DoS | 26,289 | 134,341 | 5 | 2,370 | 10 | 89.18 | 82.41 | 85.66 |
| Probe | 4,070 | 14,697 | 8,864 | 66 | 201 | 99.89 | 31.77 | 48.21 |
| Brute force | 1,271 | 242 | 2 | 2,780 | 0 | 50.74 | 64.73 | 56.89 |
| Web | 638 | 129 | 0 | 43 | 4,361 | 95.11 | 84.34 | 89.40 |

**Evidence files.** The [reduced scoring export](https://github.com/rmshr97/network-intrusion-investigation-agent/blob/main/submission/results/scores.json) covers the ten attempts and full detector partition. The [outage comparison](https://github.com/rmshr97/network-intrusion-investigation-agent/blob/main/submission/results/comparison.json) was verified and attached separately. No full-batch receipt exists. The repository includes the 02B trace and raw resource log. The README explains reconstruction and the limits of replay.

**Attribution.** MITRE ATT&CK material © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. [Licence](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
