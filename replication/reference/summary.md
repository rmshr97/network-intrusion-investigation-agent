# Approved leaf50 detector freeze

Release `freeze-aa10fa1c79d376a0e80c6936` · forest `rf-00f4367e59de22ca43c75434`
One supplementary sigmoid fitted to 213,679 matched validation records.
The raw five scores, class decision, model bytes and training assets are unchanged.
TreeSHAP targets the raw RF. No automatic action threshold. No test access.

## Earlier component-separated validation estimates

Each fold used a map trained on other components. The final map uses all the same validation rows.

Attack score | Brier | ECE | AUROC
---|---:|---:|---:
raw_attack | 0.11326 | 24.26% | 0.9050
sigmoid_attack | 0.03540 | 1.33% | 0.9035
