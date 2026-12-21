# Five minimum leaf sizes · exploratory validation

The five leaf-size configurations used 50 uniformly weighted trees with depth capped at 15. The selected model was **leaf50** (`rf-00f4367e59de22ca43c75434`). The selection process retained configurations within 0.5 percentage points of the best remaining result on each successive criterion. This tolerance does not establish equivalence.

| Criterion | Remaining candidates |
|---|---|
| Macro F1 | leaf20, leaf50 |
| Accuracy | leaf50 |
| Outside-UDP macro F1 | leaf50 |
| Equal subtype recall | leaf50 |
| Joint error and calibration comparison | leaf50 |

The choice considered missed attacks, high-score misses, false alarms, sigmoid Brier score, binary AUROC and model size. Timings span sessions and exclude agent work.

Higher five-way accuracy and macro F1 are desirable. Positive gaps favour training.

Measure | leaf1 | leaf10 | leaf20 | leaf50 | leaf100
---|---:|---:|---:|---:|---:
training accuracy | 96.85% | 96.64% | 96.60% | 96.46% | 96.36%
training macro F1 | 88.53% | 87.37% | 87.21% | 86.43% | 86.11%
training missed attacks | 11,930 | 15,155 | 15,132 | 15,998 | 18,725
validation accuracy | 69.39% | 73.82% | 74.84% | 75.90% | 75.66%
validation macro F1 | 62.11% | 63.50% | 63.78% | 64.28% | 60.51%
validation missed attacks | 46,202 | 36,653 | 34,476 | 32,268 | 28,333
accuracy gap (pp) | +27.46 | +22.82 | +21.76 | +20.56 | +20.70
macro_f1 gap (pp) | +26.42 | +23.87 | +23.42 | +22.15 | +25.60
Equal-component accuracy | 58.06% | 64.71% | 66.35% | 68.81% | 68.81%
Equal attack-subtype recall | 48.04% | 48.53% | 50.15% | 51.01% | 51.16%
Accuracy outside UDP subtype | 47.86% | 49.38% | 51.74% | 53.94% | 52.06%
Macro F1 outside UDP subtype | 57.74% | 58.19% | 59.32% | 60.48% | 57.00%
Benign false alarms | 1,438 | 1,347 | 1,478 | 1,459 | 1,743
Benign FPR | 10.81% | 10.13% | 11.11% | 10.97% | 13.11%
Misses with benign score ≥0.90 | 10,727 | 254 | 63 | 7 | 0
Raw aggregate >0.5 misses | 34,204 | 29,627 | 26,335 | 25,471 | 21,320
Raw aggregate >0.5 false alarms | 2,004 | 2,273 | 2,547 | 2,656 | 3,101
Fit seconds | 100.75 | 90.35 | 84.30 | 101.03 | 86.97
Forest MiB | 16.60 | 7.31 | 5.59 | 3.71 | 2.66
median_ms | 5.452 | 5.346 | 5.286 | 5.297 | 5.213
p95_ms | 6.253 | 5.517 | 6.606 | 11.512 | 6.451
validation_batch_seconds | 2.846 | 2.399 | 2.485 | 2.696 | 2.279
rows_per_second | 75071.920 | 89055.789 | 85983.300 | 79270.565 | 93754.836
raw_five Brier | 0.54772 | 0.48502 | 0.49676 | 0.44996 | 0.43875
raw_five ECE | 27.43% | 24.13% | 32.50% | 16.68% | 20.36%
raw_attack Brier | 0.14757 | 0.13083 | 0.12693 | 0.11326 | 0.10118
raw_attack ECE | 25.49% | 25.37% | 25.31% | 24.26% | 22.54%
sigmoid_attack Brier | 0.04579 | 0.03957 | 0.04072 | 0.03540 | 0.03580
sigmoid_attack ECE | 1.62% | 2.25% | 2.21% | 1.33% | 1.02%
Sigmoid group Brier | 0.07085 | 0.06272 | 0.06458 | 0.05635 | 0.05791
Sigmoid >0.5 misses | 108 | 366 | 305 | 622 | 994
Sigmoid >0.5 benign FPR | 83.05% | 68.08% | 70.82% | 60.71% | 60.68%
benign precision | 20.43% | 24.59% | 25.53% | 26.84% | 28.97%
benign recall | 89.19% | 89.87% | 88.89% | 89.03% | 86.89%
benign f1 | 33.24% | 38.62% | 39.67% | 41.25% | 43.46%
denial_of_service precision | 88.52% | 89.04% | 89.19% | 89.18% | 87.02%
denial_of_service recall | 73.44% | 79.43% | 80.86% | 82.41% | 84.87%
denial_of_service f1 | 80.28% | 83.96% | 84.82% | 85.66% | 85.94%
probe precision | 98.83% | 99.40% | 99.39% | 99.89% | 99.81%
probe recall | 33.20% | 32.31% | 32.34% | 31.77% | 16.71%
probe f1 | 49.70% | 48.77% | 48.80% | 48.21% | 28.62%
bruteforce precision | 46.30% | 49.14% | 49.74% | 50.74% | 50.67%
bruteforce recall | 71.15% | 68.17% | 67.12% | 64.73% | 64.00%
bruteforce f1 | 56.09% | 57.11% | 57.14% | 56.89% | 56.56%
web precision | 99.23% | 94.25% | 92.86% | 95.11% | 92.33%
web recall | 84.39% | 84.36% | 84.51% | 84.34% | 84.01%
web f1 | 91.21% | 89.03% | 88.49% | 89.40% | 87.97%

Subtype | Validation rows | leaf1 | leaf10 | leaf20 | leaf50 | leaf100
---|---:|---:|---:|---:|---:|---:
benign | 13,300 | 89.19% / 11,862 | 89.87% / 11,953 | 88.89% / 11,822 | 89.03% / 11,841 | 86.89% / 11,557
dir_bruteforce | 4,206 | 99.88% / 3 | 99.88% / 5 | 99.90% / 4 | 99.88% / 5 | 99.88% / 5
ftp | 1,685 | 69.85% / 422 | 67.24% / 457 | 66.65% / 465 | 65.28% / 479 | 64.63% / 519
http_flood | 71 | 94.37% / 1 | 94.37% / 4 | 95.77% / 3 | 94.37% / 4 | 94.37% / 4
icmp | 8,552 | 28.50% / 5,682 | 28.22% / 5,737 | 37.21% / 4,999 | 39.93% / 4,786 | 47.23% / 4,156
os_fingerprinting | 2,684 | 37.22% / 958 | 28.32% / 730 | 28.32% / 782 | 26.15% / 782 | 27.38% / 750
portscan_tcp | 21,747 | 37.07% / 32 | 37.03% / 32 | 37.06% / 33 | 36.60% / 34 | 17.13% / 37
portscan_udp | 3,467 | 5.80% / 3,257 | 5.80% / 3,255 | 5.83% / 3,255 | 5.83% / 3,254 | 5.80% / 3,255
slowloris | 10,725 | 51.66% / 4,282 | 64.10% / 2,998 | 55.45% / 3,896 | 68.64% / 2,567 | 70.76% / 2,330
sql_injection | 250 | 8.80% / 175 | 8.80% / 169 | 8.40% / 179 | 8.40% / 180 | 3.20% / 196
ssh | 2,610 | 71.99% / 630 | 68.77% / 698 | 67.43% / 728 | 64.37% / 792 | 63.60% / 858
syn | 9,925 | 43.76% / 5,160 | 44.47% / 5,137 | 53.35% / 4,283 | 55.38% / 4,097 | 62.51% / 3,394
tcp_ack | 12,332 | 26.45% / 8,864 | 28.93% / 8,574 | 42.05% / 6,969 | 45.51% / 6,576 | 55.58% / 5,333
udp | 121,481 | 85.72% / 16,305 | 92.37% / 8,430 | 92.37% / 8,444 | 92.57% / 8,263 | 93.57% / 7,031
xss | 644 | 11.49% / 431 | 11.18% / 427 | 12.27% / 436 | 11.18% / 449 | 10.56% / 465

Subtype cells give mapped-class recall / calls labelled benign. The benign row counts true negatives.
Missed attacks use the original five-way winner unless a binary screen is specified.
Latency is warmed, in-memory RF scoring only. Binary calibration is cross-fitted and diagnostic.
The selected detector retains the raw five-way decision. A supplementary sigmoid maps the attack score without a decision threshold.

## Additional reliability and generalisation checks

Measure | leaf1 | leaf10 | leaf20 | leaf50 | leaf100
---|---:|---:|---:|---:|---:
Benign scores ≥0.90 | 16,248 | 4,092 | 2,730 | 2,187 | 530
Error among those scores | 66.02% | 6.21% | 2.31% | 0.32% | 0.00%
Misses outside UDP | 29,897 | 28,223 | 26,032 | 24,005 | 21,302
Extra correct outside UDP vs leaf20 | -3,581 | -2,179 | +0 | +2,024 | +290
raw_attack AUROC | 0.8949 | 0.9030 | 0.8984 | 0.9050 | 0.9078
sigmoid_attack AUROC | 0.8909 | 0.9012 | 0.8961 | 0.9035 | 0.9068
Sigmoid >0.5 false alarms | 11,045 | 9,055 | 9,419 | 8,075 | 8,070
Folds improving binary Brier | 5/5 | 5/5 | 5/5 | 5/5 | 5/5

Outside UDP excludes only the original udp attack subtype. The >0.5 screens are illustrative.

## H1 · Tree disagreement and RF error (secondary)

As Random Forest trees disagree more, the detector is more likely to misclassify a record.
Tree disagreement D is one minus the largest hard-vote share. The three band columns show RF errors, record counts and error rates. Contrasts are in percentage points (pp). Each linked component receives equal total weight in the final column.

Configuration | D = 0 | 0 < D ≤ 0.25 | D > 0.25 | High minus zero by record (pp) | High minus zero by component (pp)
---|---:|---:|---:|---:|---:
Inverse weights | 15,820/35,487 (44.58%) | 20,964/37,813 (55.44%) | 107,632/140,379 (76.67%) | +32.09 | +18.56
Square-root weights | 13,672/34,600 (39.51%) | 33,362/51,998 (64.16%) | 37,770/127,081 (29.72%) | -9.79 | +3.71
100 trees, leaf1 | 1,268/20,581 (6.16%) | 45,443/71,921 (63.18%) | 24,829/121,177 (20.49%) | +14.33 | +33.06
Group weights | 12,209/34,748 (35.14%) | 21,432/42,123 (50.88%) | 32,204/136,808 (23.54%) | -11.60 | -10.11
Depth 25 | 18,178/47,371 (38.37%) | 27,609/39,271 (70.30%) | 54,511/127,037 (42.91%) | +4.54 | +9.64
leaf1 | 9,042/31,115 (29.06%) | 37,532/58,738 (63.90%) | 18,843/123,826 (15.22%) | -13.84 | +8.05
leaf10 | 1,068/17,363 (6.15%) | 27,637/70,188 (39.38%) | 27,240/126,128 (21.60%) | +15.45 | +18.32
leaf20 | 1,271/13,746 (9.25%) | 41,800/73,351 (56.99%) | 10,693/126,582 (8.45%) | -0.80 | +10.01
leaf50 | 74/11,693 (0.63%) | 25,442/84,868 (29.98%) | 25,976/117,118 (22.18%) | +21.55 | +27.28
leaf100 | 1,372/15,545 (8.83%) | 16,984/71,808 (23.65%) | 33,654/126,326 (26.64%) | +17.81 | +28.22

Among 10 fits with all three bands, 6 had a positive endpoint contrast and 8 had the highest error in the intermediate band.
The direction is inconsistent and error is frequently non-monotonic. Reused validation cases make these comparisons dependent. H1 lacks consistent support.
The controller treats disagreement as supplementary. It evaluates evidence sufficiency, contradictions, competing explanations and remaining resources.

Signal · error AUROC / component-weighted AUROC | leaf1 | leaf10 | leaf20 | leaf50 | leaf100
---|---:|---:|---:|---:|---:
disagreement | 0.3755 / 0.5096 | 0.3673 / 0.4631 | 0.3044 / 0.4688 | 0.3796 / 0.4981 | 0.4349 / 0.5459
fractional | 0.3775 / 0.5102 | 0.3708 / 0.4651 | 0.3042 / 0.4689 | 0.3792 / 0.4978 | 0.4355 / 0.5467
entropy | 0.4077 / 0.5132 | 0.3653 / 0.4576 | 0.3403 / 0.4282 | 0.4079 / 0.4700 | 0.3944 / 0.4417
one_minus_margin | 0.4638 / 0.5709 | 0.4302 / 0.5145 | 0.3605 / 0.5107 | 0.4618 / 0.5644 | 0.5229 / 0.6240
variance | 0.3776 / 0.5024 | 0.4520 / 0.4120 | 0.4105 / 0.4684 | 0.6202 / 0.6308 | 0.6226 / 0.6279
