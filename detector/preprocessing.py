"""Stage 04 feature contract. No label, identity or grouping fields are inputs."""
import math
import struct
from array import array
from collections import Counter, defaultdict
from statistics import median

CLASSES = ("benign", "denial_of_service", "probe", "bruteforce", "web")
TARGET = {"benign": "benign", "dos": "denial_of_service", "ddos": "denial_of_service",
          "probe": "probe", "bruteforce": "bruteforce", "web": "web"}
NUMERIC = ("duration", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts",
           "src_ip_bytes", "dst_ip_bytes", "http_trans_depth", "files_total_bytes",
           "is_GET_mthd", "http_status_error", "is_file_transfered")
CATEGORICAL = ("proto", "conn_state")
FEATURES = NUMERIC + CATEGORICAL
MIN_BENIGN = 100
MISSING = ("", "-", "?", "na", "n/a", "nan", "null", "none", "(empty)")


def parse(observation):
    """Return numeric and categorical values in the fixed schema order."""
    values = []
    for key in FEATURES:
        text = observation[key].strip()
        if text.lower() in MISSING:
            values.append(None)
        elif key in NUMERIC:
            value = float(text)
            if not math.isfinite(value):
                raise ValueError(f"Nonfinite value in {key}")
            values.append(value or 0.0)  # canonicalise negative zero
        else:
            values.append(text.lower() if key == "proto" else text.upper())
    return values


def float_key(values):
    """Compare values at the precision expected by the downstream forest."""
    return struct.pack(f"<{len(values)}f", *values)


def transform(values, fitted):
    """Apply the saved train-only imputers and one-hot layout to a parsed row."""
    result = []
    for key, value in zip(FEATURES, values, strict=True):
        if value is None:
            value = fitted["fill"][key]
        if key in NUMERIC:
            result.append(value)
        else:
            vocab = fitted["vocabulary"][key]
            result.extend(int(value == category) for category in vocab)
            result.append(int(value not in vocab))
    return result


def quantile(ordered, q):
    pos = q * (len(ordered) - 1)
    lo, hi = math.floor(pos), math.ceil(pos)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


class Columns:
    def __init__(self):
        self.rows = 0
        self.numbers = {k: array("d") for k in NUMERIC}
        self.categories = {k: Counter() for k in CATEGORICAL}

    def add(self, values):
        self.rows += 1
        for key, value in zip(FEATURES, values, strict=True):
            if value is None:
                continue
            if key in NUMERIC:
                self.numbers[key].append(value)
            else:
                self.categories[key][value] += 1

    def preprocessing(self):
        fill, vocab, mapping = {}, {}, []
        for key, xs in self.numbers.items():
            if not xs:
                raise ValueError(f"Training column {key} entirely missing")
            fill[key] = median(xs)
            mapping.append(dict(name=key, source=key))
        for key, counts in self.categories.items():
            if not counts:
                raise ValueError(f"Training column {key} entirely missing")
            fill[key] = min(counts, key=lambda v: (-counts[v], v))
            vocab[key] = sorted(counts)
            mapping.extend(dict(name=f"{key}={v}", source=key, category=v) for v in vocab[key])
            mapping.append(dict(name=f"{key}:unknown", source=key, category=None))
        return dict(fit_partition="train", training_rows=self.rows, fill=fill, vocabulary=vocab,
                    numeric="median", categorical="mode, lexical ties, one-hot with unknown",
                    precision="float32", output_features=mapping)

    def reference(self):
        stats = {}
        for key, xs in self.numbers.items():
            ordered = sorted(xs)
            stats[key] = dict(observed=len(xs), missing=self.rows-len(xs))
            if not xs:
                continue
            stats[key].update({f"p{p:02}": quantile(ordered, p/100) for p in (5, 25, 50, 75, 95)})
            stats[key]["fraction_zero"] = xs.count(0) / len(xs)
            if key in NUMERIC[-3:] and all(x in (0, 1) for x in xs):
                stats[key]["fraction_one"] = xs.count(1) / len(xs)
        for key, counts in self.categories.items():
            n = counts.total()
            stats[key] = dict(observed=n, missing=self.rows-n, counts=counts,
                              frequencies={k: v/n for k, v in counts.items()})
        return dict(rows=self.rows, fields=stats)


def fit_training(rows):
    """Consume (parsed features, mapped class) pairs from training only."""
    training, benign = Columns(), Columns()
    by_proto = defaultdict(Columns)
    counts = Counter()
    for values, target in rows:
        training.add(values)
        counts[target] += 1
        if target == "benign":
            benign.add(values)
            proto = values[len(NUMERIC)]
            if proto is not None:
                by_proto[proto].add(values)
    if set(counts) != set(CLASSES):
        raise ValueError("Training lacks one or more approved classes")
    fitted = training.preprocessing()
    fitted["class_weights"] = {k: training.rows / (len(CLASSES)*counts[k]) for k in CLASSES}
    reference = {
        "fit_partition": "train", "population": "benign, unweighted, observed before imputation",
        "quantiles": "linear interpolation at (n-1)*q", "global": benign.reference(),
        "minimum_protocol_rows": MIN_BENIGN,
        "protocol_support": {k: v.rows for k, v in by_proto.items()},
        "by_protocol": {k: v.reference() for k, v in by_proto.items() if v.rows >= MIN_BENIGN},
        "fallback": "Use global for missing, unseen or sparse protocols and record the reason.",
    }
    return fitted, reference
