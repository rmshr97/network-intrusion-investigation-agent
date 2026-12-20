"""Exact polynomial integration of path-dependent TreeSHAP for the frozen classifier."""
import math
import numpy as np

from detector.predict import check, class_indices

TOLERANCE = 1e-8
# Each leaf contains <=15 distinct features, hence marginal degree <=14.
# Eight-point Gauss-Legendre quadrature integrates polynomials through degree 15.
_nodes, _weights = np.polynomial.legendre.leggauss(8)
T = (_nodes+1)/2
W = _weights/2


def tree_attribution(tree, x, column):
    """Return expected value, Shapley vector and observed leaf probability for one tree.

    For each path, q is the branch fraction if a feature is unknown and z is
    the observed branch indicator if known. Multiply repeated splits before
    integrating. A missing player contributes a factor of one. Integrating
    over inclusion probabilities gives each coalition its Shapley weight.
    """
    check(tree.max_depth <= 15 and tree.value.shape[1] == 1, "Unexpected RF tree layout")
    width = len(x)
    q = np.ones((tree.n_leaves, width))
    z = np.ones_like(q)
    leaf = np.empty(tree.n_leaves)
    mass = tree.weighted_n_node_samples
    values = tree.value[:, 0, :]
    probabilities = values[:, column] / values.sum(axis=1)
    check(np.isfinite(probabilities).all() and (mass > 0).all(), "Invalid tree support")
    stack = [(0, {})]
    count = 0
    while stack:
        node, path = stack.pop()
        left, right = tree.children_left[node], tree.children_right[node]
        if left == -1:
            for j, (fraction, match) in path.items():
                q[count, j], z[count, j] = fraction, match
            leaf[count] = probabilities[node]
            count += 1
            continue
        j = int(tree.feature[node])
        check(0 <= j < width and right >= 0, "Invalid tree split")
        selected = left if float(x[j]) <= tree.threshold[node] else right
        fraction, match = path.get(j, (1., 1.))
        for child in (left, right):
            updated = path.copy()
            updated[j] = (fraction * mass[child]/mass[node], match * (child == selected))
            stack.append((child, updated))

    check(count == len(leaf), "Inconsistent leaf count")
    active = z.prod(axis=1)
    check(active.sum() == 1, "Expected a single path for the case")
    prediction = float(active @ leaf)
    baseline = float(q.prod(axis=1) @ leaf)
    check(abs(baseline - probabilities[0]) <= TOLERANCE, "Branch weights disagree with tree root")
    delta = z-q
    phi = np.zeros(width)
    for t, weight in zip(T, W):
        factors = q + t*delta
        # All factors are positive at interior nodes of this quadrature.
        path_product = leaf * factors.prod(axis=1)
        phi += weight * (path_product[:, None] * (delta/factors)).sum(axis=0)
    check(abs(baseline + float(phi.sum()) - prediction) <= TOLERANCE, "Tree additivity failed")
    return baseline, phi, prediction


def explain_forest(forest, vector, class_id, score):
    """Follow sklearn's float32 input conversion and encoded class order."""
    x = np.asarray(vector, dtype=np.float32)
    check(x.shape == (forest.n_features_in_,) and np.isfinite(x).all(), "Invalid transformed row")
    encoded = class_indices(forest.classes_).index(class_id)
    base, observed, phi = 0., 0., np.zeros(len(x))
    for estimator in forest.estimators_:
        col = class_indices(estimator.classes_).index(encoded)
        expected, contributions, actual = tree_attribution(estimator.tree_, x, col)
        base += expected
        phi += contributions
        observed += actual
    count = len(forest.estimators_)
    check(count > 0 and math.isclose(observed/count, score, abs_tol=TOLERANCE, rel_tol=0),
          "Wrong class score or tree traversal")
    base, phi = base/count, phi/count
    check(np.isfinite(phi).all() and abs(base + float(phi.sum()) - score) <= TOLERANCE,
          "Forest additivity failed")
    return base, phi.tolist()
