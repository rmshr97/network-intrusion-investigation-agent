# Metacognitive Regulation of Computational Resources in Evidence-Based Network Intrusion Investigation

**Rahul Mishra · December 2026**<br>
[Repository](https://github.com/rmshr97/network-intrusion-investigation-agent) · [Demonstration video (03B)](https://github.com/rmshr97/network-intrusion-investigation-agent/blob/main/NetsLab-Investigation-03B-Live-OBS-Uncut.mp4) · [Evidence trace (02B)](https://github.com/rmshr97/network-intrusion-investigation-agent/tree/main/submission/02B)

**Abstract.** Evidence-based network intrusion investigation requires balancing the acquisition of sufficient evidence against computational cost. This study investigates whether metacognitive monitoring can improve this balance in a lightweight, locally executed AI agent. The proposed system integrates Random Forest classification, traffic inspection, SHAP-based explanation and security knowledge retrieval, comparing conventional and adaptive evidence-disclosure policies on the NetsLab-5GORAN-IDD dataset. The detector achieved 77.98% accuracy and 67.71% macro F1 on 213,679 held-out records. Across three pairs with complete energy measurements, the adaptive policy consumed 27.41% less CPU package energy. However, all eight completed investigations abstained, preventing meaningful conclusions about decision-quality preservation. The findings demonstrate preliminary resource savings while highlighting the challenges of evidence sufficiency and uncertainty assessment.

## 1. Introduction

A burst of traffic can reflect a denial-of-service attack or a legitimate surge in demand. A Random Forest (RF) can recognise a traffic pattern associated with past attacks. To establish disruption, an analyst also needs to know whether the traffic persisted and whether service availability deteriorated [9,11,13]. Explaining why the detector raised an alert answers a different question from establishing what happened on the network.

This distinction matters for an investigator running on a local CPU. Every additional observation takes time to obtain and process. A longer explanation may help an analyst understand a prediction without resolving the uncertainty that matters for a decision. When should an agent spend more resources, and when should it withhold judgement?

We study this choice through metacognitive monitoring, the explicit assessment of what is known, what remains uncertain and which action could resolve that uncertainty [5]. We compare two ways of presenting the same underlying evidence to a local language model. The primary question is whether a more selective presentation can save energy while preserving the quality of the investigation.

### Research hypotheses

- **H1 · Detector error (secondary).** As Random Forest trees disagree more, the detector is more likely to misclassify a record.
- **H2 · Computational efficiency and investigation quality (primary).** Progressive disclosure reduces mean energy per attempted investigation compared with a conventional tool-using agent while preserving detection and justification quality within predefined tolerances.
- **H3 · Adaptive allocation of effort (secondary).** The adaptive agent requests additional evidence more frequently on RF errors than on correct RF predictions.

We first evaluate the detector across the full held-out partition. We then examine a smaller set of cases in which the agent had to decide whether the available evidence justified endorsing the detector’s prediction.

## 2. Methodology

### 2.1 Network observations and scenario labels

We used the network records from NetsLab-5GORAN-IDD [1]. The labels describe experimental scenarios, so an individual flow may carry an attack label even when its observed behaviour has an ordinary explanation. We therefore treated agreement with a label as a classification outcome and the detector’s prediction as a preliminary lead requiring corroboration.

The five classes were benign, denial of service (DoS), probe, brute force and web. We combined DoS and distributed DoS because a single flow cannot establish coordination across hosts. We retained the original categories and subtypes for analysis. Radio telemetry was excluded because the network records lacked a verified event clock and device mapping for label-independent alignment.

### 2.2 Classification and explanation

The RF [2] used 14 predictors describing protocol, connection state, duration, traffic in each direction and HTTP or file observations. We fitted preprocessing on training data alone. The selected forest comprised 50 bootstrap trees with uniform class weights, a maximum depth of 15 and a minimum of 50 samples per leaf. The class with the highest mean tree probability supplied the lead.

A sigmoid fitted on validation data supplied a separate estimate of attack probability. It imposed no threshold and left the five-class decision unchanged. TreeSHAP [3] explained the raw winning score. We checked that the baseline and signed contributions reconstructed that score to within 10⁻⁸. These contributions describe how the model responded to the inputs [6].

### 2.3 Agent architecture and metacognitive regulation

![Investigation architecture and separation of evaluation labels](figures/architecture.svg)

**Figure 1.** The local model selects an action, receives its result and can revise the next request [4]. The controller records the evidence for each claim. Scenario labels enter only during independent evaluation.

The agent compares traffic with 61,446 benign training records. It reports when fewer than 100 records for a protocol require the global reference. It queries the RF, obtains its explanation and searches 22 offline passages with BM25. The corpus includes seven MITRE ATT&CK entries. Each passage has a stable identifier, source and locator. Explanation requires a detector result. The model can otherwise vary tool order. The controller tracks missing evidence, contradictions, competing explanations and the remaining budget.

When an unresolved question admits a useful follow-up, the agent can request a targeted comparison or another search. If all four tools succeed, it can endorse the RF lead or abstain and refer the case for review. It cannot substitute another class. Missing mandatory evidence leaves the investigation incomplete. Tree disagreement is supplementary and never determines escalation.

## 3. Experimental Design

### 3.1 Two evaluations with different units of analysis

After removing exact copies, we allocated linked records together to limit leakage across training, validation and test partitions. We selected the RF and fitted its calibration before opening the test partition. Appendix A describes the linkage rules, distribution shift and selection procedure.

**Detector evaluation.** We scored all 213,679 held-out records once. We measured five-class accuracy, macro F1, class-specific errors and calibration. For H1, we defined disagreement D as one minus the fraction of trees voting for the most common class. A tree cast one vote for its highest-scoring class. The RF decision instead averaged class probabilities, so it could differ from the most common vote.

We grouped disagreement into three bands, D = 0, 0 < D ≤ 0.25 and D > 0.25. We compared error rates in the highest and unanimous bands with component-adjusted 95% confidence intervals and examined the intermediate band for departures from monotonicity. We also gave each linked component equal total weight in a sensitivity analysis. Validation motivated treating H1 as secondary. Its direction and measure remained unchanged.

**Agent evaluation.** We drew 40 cases from distinct held-out components, with four correct RF predictions and four errors per class. The first draw in each stratum favoured the narrowest gap between the top two class scores. Later draws and execution order used seed 42. This design favoured difficult cases. The agent saw an opaque identifier and 14 predictor values. The evaluator kept labels, selection information and saved predictions separate.

Computational constraints limited evaluation to the first five scheduled cases. **The study did not meet the minimum of 20 cases or cover all attack classes.** Each case went to both policies, alternating which ran first. All ten attempts count towards decision quality. Only cases with valid measurements for both policies in the same warm session contribute to the energy comparison.

### 3.2 Evidence disclosure and energy measurement

Baseline A presented standard traffic comparisons, all feature contributions and the requested passages. Adaptive B initially showed compact comparisons, the strongest signed contributions, selected excerpts and unresolved questions. Both policies retained full evidence records and used the same local model, four mandatory tools and resource limits (Appendix B).

For H2, we compared mean CPU package joules per attempted investigation. CodeCarbon read the Windows Energy Metering Interface from case submission through structural validation [7,17]. We computed paired differences as B minus A and divided the mean difference by the mean for A to obtain percentage change. We excluded warm-up and never imputed missing energy.

H2 required complete paired readings and lower mean energy for B than for A. Accuracy, macro F1 and decision coverage could each fall by at most five percentage points. Benign false alarms and unsupported claims could each rise by at most five points. Tool completion and citation resolution could not decline. Abstentions and incomplete attempts counted as misses. The audit protocol counted contradicted or insufficiently supported claims among all checkable factual claims, including uncited ones.

### 3.3 Measuring investigative effort

For H3, we compared the fraction of cases in which B requested additional evidence after an RF error with the fraction after a correct RF prediction. We counted denied requests and excluded mandatory calls, duplicates, cache hits and retries. We examined whether the controller had offered an eligible follow-up and used A as a descriptive comparison.

## 4. Results

### 4.1 Detector performance on the full held-out partition

The RF matched the scenario label on 166,633 of 213,679 records (77.98%). Macro precision, recall and F1 were 72.82%, 72.96% and 67.71%. Performance varied substantially across classes. The RF detected 82.36% of DoS records but only 49.89% of probes. It classified 32,835 of 200,379 attack records as benign and raised false alarms on 13.98% of benign records.

**Table 1.** Held-out confusion matrix. Rows denote scenario labels and the first five numeric columns give predicted counts. Precision (P), recall (R) and F1 are percentages.

| Scenario | Benign | DoS | Probe | Brute | Web | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Benign | 11,441 | 1,621 | 1 | 229 | 8 | 25.84 | 86.02 | 39.74 |
| DoS | 26,468 | 134,255 | 5 | 2,277 | 9 | 92.19 | 82.36 | 87.00 |
| Probe | 4,340 | 9,379 | 13,917 | 48 | 214 | 99.91 | 49.89 | 66.54 |
| Brute force | 1,301 | 249 | 6 | 2,737 | 2 | 51.32 | 63.73 | 56.86 |
| Web | 726 | 120 | 1 | 42 | 4,283 | 94.84 | 82.81 | 88.42 |

DoS accounted for most test records. Accuracy fell to 67.87% when the UDP attack subtype was excluded. Even the high aggregate web F1 concealed poor performance on specific subtypes. The RF misclassified 257 of 278 SQL injection records and 624 of 674 cross-site scripting records.

The five-class Brier score was 0.4172 and the top-score expected calibration error was 22.27%. On the separate binary task, sigmoid calibration reduced Brier score from 0.10700 to 0.03652 and ten-bin calibration error from 21.95% to 1.58%. The area under the receiver operating characteristic curve (AUROC) remained 0.89656.

### 4.2 H1 · Detector error and tree disagreement

![H1 · Held-out RF error by tree disagreement, by record and by component](figures/disagreement.svg)

**Figure 2.** RF error rates across prespecified disagreement bands. Whiskers show component-adjusted 95% confidence intervals for the record-level estimates. Both weighting schemes place the highest error rate in the intermediate band.

The high band exceeded unanimity by 20.37 percentage points (95% CI 6.86 to 33.89), or 27.42 points with equal component weight. Yet error fell from 24.76% in the intermediate band to 21.63% in the high band. Disagreement ranked errors poorly, with AUROC 0.4612 by record and 0.4953 with equal component weight. **H1 lacked consistent support.**

### 4.3 H2 · Computational efficiency and investigation quality

Of five attempted cases, the RF classified two correctly by scenario and three correctly as benign or attack. The sample contained no brute force or web cases. Interruptions left three complete pairs covering two benign cases and one probe.

![H2 · CPU package energy for baseline A and adaptive B, complete pairs 02–04](figures/energy.svg)

**Figure 3.** CPU package energy on the three complete pairs. Run 01A stopped before the first model response with no valid counter increment. Run 05B stopped mid-call with no resource record. The paired means exclude the unpaired readings of 810.08 J for 01B and 1,209.31 J for 05A.

**Table 2.** Quality measures cover five assignments per policy. Resource means cover the three pairs in Figure 3.

| Measure | Baseline A | Adaptive B |
|---|---:|---:|
| Completed with four tools / assigned | 4/5 | 4/5 |
| Completed abstentions / incomplete | 4 / 1 | 4 / 1 |
| Definite decisions / assigned | 0/5 | 0/5 |
| Benign false alarms | 0/3 | 0/3 |
| Resolved / emitted references | 92/92 | 125/125 |
| Mean CPU package energy | 1,179.86 J | 856.46 J |
| Mean latency, complete pairs | 148.53 s | 107.70 s |
| Mean input / output tokens | 5,000.67 / 232.00 | 3,304.00 / 209.67 |
| Mean model time, complete pairs | 140.16 s | 99.24 s |
| Mean model / tool calls | 4 / 4 | 4 / 4 |
| Mean sampled peak memory | 1,394.58 MiB | 1,394.29 MiB |

B used less energy in every complete pair, averaging 323.40 J less (27.41%, paired SD 63.13 J). Mean latency fell by 40.84 s (27.49%). The policies made the same number of calls, but B processed 33.93% fewer input tokens. Almost all the time difference arose during inference.

All eight completed investigations abstained. Neither policy corrected an RF error. Exact and binary accuracy across assignments were zero, and accuracy among definite decisions was undefined. Missing classes precluded five-class macro F1. **H2 remains inconclusive because the observed energy reduction does not establish that investigation quality was preserved.**

### 4.4 H3 · Adaptive allocation of investigative effort

No completed investigation offered an eligible follow-up. B requested further evidence on 0/3 observed RF errors and 0/1 correct prediction. A recorded 0/2 in each group. The interrupted histories are unknown, so B’s request rate on correct predictions could range from 0% to 50%. **H3 remains inconclusive.**

## 5. Discussion

### 5.1 What the agent could justify

Case 02B illustrates why a high attack score can coexist with insufficient evidence. The RF favoured DoS with a score of 0.504, and the calibrated probability of any attack was 0.937. Yet the eight outbound and fourteen inbound TCP packets fell within the benign 5th–95th percentile ranges. Neither direction carried application bytes. Duration reduced the raw DoS score by 0.127, while zero destination bytes increased it by 0.048. An ordinary connection remained plausible. A single flow could establish neither a sustained rate nor a service disruption.

All 31 citations in the report resolved. Nevertheless, the report stated that no directly relevant guidance was available after retrieving a passage on service exhaustion [13]. Whether that passage supported a claim about this flow requires human judgement. Across both policies, eight reports remain unaudited and two are missing. The unsupported-claim rate and the necessity of each abstention remain unknown.

### 5.2 Removing the explanation

We repeated case 01B with the explanation tool disabled, separately from the hypothesis tests. Inspection, retrieval and detector results matched the original, including the raw DoS score of 0.602 and calibrated attack score of 0.992. Both runs withheld classification. The original investigation completed with one attribution claim. After the first explanation request and its retry failed, the controller marked the new report incomplete. It identified the missing explanation, omitted all attribution claims and resolved all 28 citations against the remaining evidence.

The intervention changed what the report asserted while leaving the decision unchanged. The controller offered only a retry after the initial failure and enforced the stopping rule. The observed behaviour therefore supports a claim about the controller’s safeguards. It cannot establish that the language model independently recognised the evidence gap.

### 5.3 Interpreting the limits of the evidence

Unanimity offered uneven reassurance. The RF misclassified all 37 unanimous probe records and correctly classified all 7,672 unanimous DoS records. Escalating only the highest disagreement band would have overlooked 25,327 errors in the middle band. These findings support keeping disagreement supplementary to the assessment of contradictions and competing explanations.

The missing evidence differs by attack. Probing requires observations across destinations or ports [8,14], brute force calls for authentication records [10,15], and HTTP metadata alone cannot identify an injection payload [12]. More detail about the same flow cannot supply these observations.

The shorter inputs under B offer a plausible explanation for the lower inference time. Three pairs cannot separate the effects of prompt length, case mix and execution order. Moreover, the absence of eligible follow-ups means the experiment provides little evidence about how the agent would allocate effort when further information could change its decision. The targeted sample and distribution shift within a single testbed also limit generalisation.

## 6. Conclusion

Pairing energy measurements with evidence traces showed where the policies differed. Adaptive disclosure used fewer input tokens while making the same number of tool calls. It reduced CPU package energy in all three measured pairs. With zero decision coverage, the study could not establish that it preserved quality.

A larger evaluation should cover every attack class across independent sessions. It should include cases where a follow-up can distinguish plausible explanations, with blinded reviewers assessing both factual support and whether abstention was warranted.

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

MITRE ATT&CK material © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. [Licence](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

## Appendix A. Data and detector selection

### A.1 Source and partition diagnostics

The network CSV SHA-256 was `656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9`. The supplied metadata lists the [dataset DOI](https://doi.org/10.34740/kaggle/dsv/12757426) and [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The cache header matched the supplied metadata. The release mapping was not independently verified.

The version 4 cache contained 1,723,817 network rows. We removed 83,635 exact copies, retaining observations even when the same predictor vector had conflicting mapped labels. There were 4,215 such vectors. We linked records transitively through shared UIDs, identical predictor vectors or bidirectional five-tuples.

| Partition · seed 42 | Rows | Linked groups | Benign | DoS | Probe | Brute force | Web |
|---|---:|---:|---:|---:|---:|---:|---:|
| Training | 1,212,824 | 13,500 | 61,446 | 726,760 | 127,497 | 19,976 | 277,145 |
| Validation | 213,679 | 95,291 | 13,300 | 163,015 | 27,898 | 4,295 | 5,171 |
| Test | 213,679 | 95,281 | 13,300 | 163,014 | 27,898 | 4,295 | 5,172 |

Seven checks found no overlap across partitions in UIDs, predictor vectors, five-tuples, connected components, exact rows, record IDs or transformed vectors. Nevertheless, 2,434 address pairs recurred and session boundaries were unknown. One component held 90.48% of training rows. Web prevalence fell from 22.85% in training to 2.42% in validation. The UDP attack subtype rose from 1.52% to 74.52% of DoS records.

### A.2 Model selection and validation

We excluded identifiers, addresses, ports, labels, service, history, missed bytes and numeric protocol. Training medians, modes and one-hot encoding mapped 14 of 26 fields to 31 model inputs. We compared ten fits on the same validation split. With 50 trees, uniform class weights raised macro F1 from 42.78% under inverse-frequency weighting to 62.11%. The 100-tree trial yielded 54.52% and the depth-25 trial yielded 46.08%.

| Minimum leaf size | Accuracy | Macro F1 | Missed attacks | Probe recall |
|---|---:|---:|---:|---:|
| 1 | 69.39% | 62.11% | 46,202 | 33.20% |
| 10 | 73.82% | 63.50% | 36,653 | 32.34% |
| 20 | 74.84% | 63.78% | 34,476 | 31.77% |
| 50 · selected | 75.90% | 64.28% | 32,268 | 31.77% |
| 100 | 75.66% | 60.51% | 28,333 | 16.71% |

We prioritised macro F1, accuracy and performance outside the UDP subtype independently of disagreement. A minimum leaf size of 100 reduced missed attacks but nearly halved probe recall relative to 50. Training accuracy of 96.46% exceeded validation by 20.56 percentage points. Reusing one split and seed limits the selection evidence.

Validation macro precision, recall and F1 were 72.35%, 70.46% and 64.28%. The confusion matrix follows the conventions of Table 1.

| Scenario | Benign | DoS | Probe | Brute | Web | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Benign | 11,841 | 1,223 | 3 | 220 | 13 | 26.84 | 89.03 | 41.25 |
| DoS | 26,289 | 134,341 | 5 | 2,370 | 10 | 89.18 | 82.41 | 85.66 |
| Probe | 4,070 | 14,697 | 8,864 | 66 | 201 | 99.89 | 31.77 | 48.21 |
| Brute force | 1,271 | 242 | 2 | 2,780 | 0 | 50.74 | 64.73 | 56.89 |
| Web | 638 | 129 | 0 | 43 | 4,361 | 95.11 | 84.34 | 89.40 |

## Appendix B. Measurement and reproducibility

### B.1 Detector and agent configuration

The RF used Gini splits, square-root feature sampling and seed 42. Fitting took 101.03 s, the model occupied 3.71 MiB and median warmed prediction took 5.30 ms. In five component-separated validation folds, a sigmoid on the log odds of one minus the benign score reduced binary Brier score from 0.11326 to 0.03540. A 0.50 cutoff flagged 60.71% of benign validation records. We fitted the final sigmoid on all validation records and applied no cutoff.

Validation error peaked in the middle disagreement band in eight of ten fits. The selected model’s rates were 0.63%, 29.98% and 22.18% (error AUROC 0.3796). For the held-out intervals, we aggregated error residuals by linked component and included covariance between bands in the normal approximation for the contrast.

Qwen2.5-1.5B-Instruct [16] ran in llama.cpp b13550 on a Windows x64 Core i5-10310U with 15.71 GiB RAM, four CPU threads and no GPU. Both policies used one slot, 4,096 context tokens, greedy schema-constrained output, seed 42 and up to 256 generated tokens per call. Limits were 11 model calls, eight tool attempts, 32,768 combined tokens, 600 seconds and one retry per failed action type.

### B.2 Case selection and measurement

Sampling and order used separate seeded hashes. No case was replaced. The table lists the ten standard attempts. The controlled explanation outage is separate.

| Case | Scenario | RF lead | Baseline A | Adaptive B |
|---|---|---|---|---|
| 01 | Benign | DoS | Interrupted | Abstained |
| 02 | Benign | DoS | Abstained | Abstained |
| 03 | Probe | Web | Abstained | Abstained |
| 04 | Benign | Benign | Abstained | Abstained |
| 05 | DoS | DoS | Abstained | Interrupted |

The complete pairs ran on mains in one warm session after synthetic warm-ups, which were excluded from measurement. Call starts, results and cache origins were logged under investigation and call IDs. The CPU package counter [7,17] includes background activity and excludes other device domains, setup and training. Peak memory sums concurrent driver, server and tool working sets sampled every 200 ms. Shared pages may count twice and peaks may be missed. B used 252.38 J less in the single AB pair and 358.91 J less on average in the two BA pairs. Cases differed by order. There were no scored repeats or per-request energy measurements.

### B.3 Record identifiers and access

| Artifact | Identifier |
|---|---|
| RF | `rf-00f4367e59de22ca43c75434` |
| Release | `freeze-aa10fa1c79d376a0e80c6936` |
| BM25 index | `kb-6edc95de99c85d6ec6391db6` |
| Frozen design | `stage12-e626459d5c94fcc096660c69` |
| Evaluation scope | `reduced.json`, first ten scheduled attempts |
| Sample 02B | `261136e1937161f46b7a56787fbba087` |
| Investigation | `d86c47801c374a979e07dec3aaef2f1d` |

The recorded 02B calls ended in 002 (inspect), 004 (retrieve), 006 (detect) and 008 (explain). Claims C04–07 cite `OBS-04213d5501a3ee6c58125711`. C15 cites `DET-760c7faba6e291943c4891de`. C16 cites `EXP-ff8bc314455adecd7b534e2f`. C17 cites `mitre-t1499-002-5b0ace2e605d32b3` from `KNW-b4e6198c4a6f6b9824ec4cd5`. All four calls were live at collection. The trace stores arguments, timestamps, status, duration and returned evidence. No cache hits were recorded for 02B.

The [reduced scoring export](https://github.com/rmshr97/network-intrusion-investigation-agent/blob/main/submission/results/scores.json) covers the ten attempts and full detector partition. The [outage comparison](https://github.com/rmshr97/network-intrusion-investigation-agent/blob/main/submission/results/comparison.json) was verified and attached separately. No full-batch receipt exists. The repository includes the 02B trace and raw resource log. The README explains reconstruction and the limits of replay.
