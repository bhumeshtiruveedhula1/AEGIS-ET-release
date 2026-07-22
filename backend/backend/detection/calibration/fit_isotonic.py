"""
backend/detection/calibration/fit_isotonic.py
==============================================
Calibration compatibility shim for Docker deployment.

The calibrator .pkl artifact was pickled with the class at:
    calibration.fit_isotonic.IsotonicCalibrator
(from aegis_ml_lab/calibration/fit_isotonic.py)

In the Docker container, aegis_ml_lab is not on sys.path, so pickle.load
fails with: No module named "calibration"

FIX: This shim re-exports the identical IsotonicCalibrator class so that:
    import calibration.fit_isotonic
resolves inside the container without requiring aegis_ml_lab.

The class is self-contained (sklearn.isotonic + numpy only).
No training logic is included — inference (predict_proba) only needs
the _iso attribute (IsotonicRegression) which was serialised in the pkl.
"""

from __future__ import annotations

import numpy as np  # noqa: TCH002  — used at runtime in predict_proba/fit
import structlog
from sklearn.isotonic import IsotonicRegression

logger = structlog.get_logger(__name__)

# Minimum calibration samples to fit a meaningful calibrator.
_MIN_CAL_SAMPLES = 10


class IsotonicCalibrator:
    """
    Wrapper around sklearn IsotonicRegression for anomaly score calibration.

    Maps raw IsolationForest decision_function values to calibrated
    probabilities in [0, 1].  Higher output = more likely anomaly.

    This is the canonical class definition referenced by the calibrator .pkl
    artifact.  It is identical to aegis_ml_lab/calibration/fit_isotonic.py
    and is duplicated here to make the pkl loadable inside the Docker container
    (where aegis_ml_lab is not on sys.path).
    """

    def __init__(self, entity_type: str, run_id: str) -> None:
        self.entity_type = entity_type
        self.run_id = run_id
        self._iso: IsotonicRegression | None = None
        self._n_cal_samples: int = 0
        self._n_attack: int = 0
        self._n_normal: int = 0

    @property
    def is_fitted(self) -> bool:
        return self._iso is not None

    def predict_proba(self, raw_scores: np.ndarray) -> np.ndarray:
        """
        Map raw IF decision_function scores to calibrated probabilities [0, 1].

        Parameters
        ----------
        raw_scores : 1-D array of raw IsolationForest decision_function values.
                     sklearn convention: lower (more negative) = more anomalous.

        Returns
        -------
        np.ndarray of floats in [0, 1].  Higher = more likely anomaly.
        """
        if not self.is_fitted:
            raise RuntimeError(
                "IsotonicCalibrator.predict_proba() called before fit(). "
                "The calibrator pkl was not loaded correctly."
            )
        # Negate: sklearn IF scores are lower-is-worse; isotonic was fitted
        # on negated scores so higher input = higher probability.
        return self._iso.predict(-raw_scores)

    def fit(self, raw_scores: np.ndarray, labels: np.ndarray) -> IsotonicCalibrator:
        """Fit isotonic calibrator on calibration split. Used during training only."""
        if len(raw_scores) < _MIN_CAL_SAMPLES:
            raise ValueError(
                f"Need >= {_MIN_CAL_SAMPLES} calibration samples, got {len(raw_scores)}"
            )
        x = -raw_scores
        self._iso = IsotonicRegression(out_of_bounds="clip", increasing=True)
        self._iso.fit(x, labels.astype(float))
        self._n_cal_samples = len(raw_scores)
        self._n_attack = int(labels.sum())
        self._n_normal = int((labels == 0).sum())
        return self

    def summary(self) -> dict:
        return {
            "entity_type": self.entity_type,
            "run_id": self.run_id,
            "n_calibration_samples": self._n_cal_samples,
            "n_attack": self._n_attack,
            "n_normal": self._n_normal,
            "is_fitted": self.is_fitted,
        }
