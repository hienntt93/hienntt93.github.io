"""
ML-based anomaly detector for O-RAN xApp security research.
Models: IsolationForest (per-role one-class), RandomForest (multi-class attack
type), LSTM Autoencoder (sequential behaviour, numpy-based), One-Class SVM.
Provides ensemble voting and online incremental learning.
"""

from __future__ import annotations

import collections
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

# sklearn is assumed installed
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from sklearn.exceptions import NotFittedError

# ---------------------------------------------------------------------------
# Attack type taxonomy
# ---------------------------------------------------------------------------

ATTACK_TYPES = [
    "benign",
    "data_theft",
    "denial_of_service",
    "integrity_attack",
    "privilege_escalation",
    "evasion",
    "subscription_bombing",
]

ATTACK_INDEX: Dict[str, int] = {a: i for i, a in enumerate(ATTACK_TYPES)}

# ---------------------------------------------------------------------------
# Detection result
# ---------------------------------------------------------------------------

@dataclass
class MLDetectionResult:
    """Output of the ML detector for one xApp observation."""
    xapp_id: str
    timestamp: float
    is_anomaly: bool
    anomaly_score: float              # 0.0 (benign) → 1.0 (highly anomalous)
    attack_type: str                  # from ATTACK_TYPES
    attack_probabilities: Dict[str, float] = field(default_factory=dict)
    model_scores: Dict[str, float]    = field(default_factory=dict)
    confidence: float                 = 0.0
    sequence_score: float             = 0.0  # from LSTM autoencoder
    note: str                         = ""


# ---------------------------------------------------------------------------
# LSTM Autoencoder (numpy-only, no PyTorch dependency)
# ---------------------------------------------------------------------------

class LSTMAutoencoder:
    """
    Lightweight numpy-based LSTM autoencoder for sequential anomaly detection.
    Architecture: encoder LSTM (hidden_size) → bottleneck → decoder LSTM.
    Reconstruction error = anomaly score.

    For production, replace with a PyTorch/Keras equivalent; this
    implementation provides a realistic interface with a simplified LSTM cell.
    """

    def __init__(
        self,
        input_size: int,
        hidden_size: int = 32,
        sequence_length: int = 20,
    ) -> None:
        self.input_size     = input_size
        self.hidden_size    = hidden_size
        self.sequence_length = sequence_length
        self._fitted        = False
        self._threshold     = 0.0
        self._scaler        = StandardScaler()

        rng = np.random.default_rng(42)
        # Encoder weights (simplified single-layer)
        scale = 1.0 / math.sqrt(hidden_size)
        self._Wh_enc = rng.normal(0, scale, (hidden_size, hidden_size))
        self._Wx_enc = rng.normal(0, scale, (hidden_size, input_size))
        self._bh_enc = np.zeros(hidden_size)
        # Decoder weights
        self._Wh_dec = rng.normal(0, scale, (hidden_size, hidden_size))
        self._Wx_dec = rng.normal(0, scale, (input_size, hidden_size))
        self._bh_dec = np.zeros(hidden_size)
        self._bo_dec = np.zeros(input_size)

    def _lstm_step(
        self, x: np.ndarray, h: np.ndarray, Wh: np.ndarray, Wx: np.ndarray, b: np.ndarray
    ) -> np.ndarray:
        """Single tanh-gated RNN step (simplified GRU-like)."""
        return np.tanh(Wh @ h + Wx @ x + b)

    def _encode(self, seq: np.ndarray) -> np.ndarray:
        """Encode a sequence of shape (T, F) to a hidden vector."""
        h = np.zeros(self.hidden_size)
        for t in range(len(seq)):
            h = self._lstm_step(seq[t], h, self._Wh_enc, self._Wx_enc, self._bh_enc)
        return h

    def _decode(self, h: np.ndarray, steps: int) -> np.ndarray:
        """Decode hidden vector to a reconstructed sequence."""
        out = np.zeros((steps, self.input_size))
        for t in range(steps):
            h      = self._lstm_step(np.zeros(self.input_size), h,
                                     self._Wh_dec, np.zeros((self.hidden_size, self.input_size)), self._bh_dec)
            out[t] = self._Wx_dec @ h + self._bo_dec
        return out

    def fit(self, sequences: np.ndarray, percentile: float = 95.0) -> None:
        """
        Fit on benign sequences of shape (N, T, F).
        Sets the anomaly threshold at the `percentile` of reconstruction errors.
        """
        N, T, F = sequences.shape
        flat = sequences.reshape(N, T * F)
        self._scaler.fit(flat)
        errors = []
        for i in range(N):
            seq   = sequences[i]
            err   = self._reconstruction_error(seq)
            errors.append(err)
        self._threshold = float(np.percentile(errors, percentile))
        self._fitted    = True

    def _reconstruction_error(self, seq: np.ndarray) -> float:
        h_enc = self._encode(seq)
        rec   = self._decode(h_enc, len(seq))
        return float(np.mean((seq - rec) ** 2))

    def predict(self, seq: np.ndarray) -> Tuple[float, bool]:
        """
        Return (reconstruction_error, is_anomaly) for one sequence (T, F).
        """
        err      = self._reconstruction_error(seq)
        threshold = self._threshold if self._fitted else float("inf")
        return err, err > threshold

    def score(self, seq: np.ndarray) -> float:
        """Return normalised anomaly score in [0, 1]."""
        err = self._reconstruction_error(seq)
        if self._threshold > 0:
            return float(np.clip(err / (2.0 * self._threshold), 0.0, 1.0))
        return 0.0


import math   # noqa: E402 – needed above


# ---------------------------------------------------------------------------
# Per-role IsolationForest wrapper
# ---------------------------------------------------------------------------

class RoleIsolationForest:
    """One IsolationForest per xApp role, fitted on benign data."""

    def __init__(self, contamination: float = 0.05, n_estimators: int = 100) -> None:
        self._contamination = contamination
        self._n_estimators  = n_estimators
        self._models: Dict[str, IsolationForest] = {}
        self._scalers: Dict[str, StandardScaler]  = {}
        self._fitted: Dict[str, bool]             = {}
        self._lock = threading.Lock()

    def fit(self, role: str, X: np.ndarray) -> None:
        """Fit on benign feature matrix X (N, F) for `role`."""
        with self._lock:
            scaler = StandardScaler()
            Xs     = scaler.fit_transform(X)
            model  = IsolationForest(
                n_estimators=self._n_estimators,
                contamination=self._contamination,
                random_state=42,
            )
            model.fit(Xs)
            self._models[role]  = model
            self._scalers[role] = scaler
            self._fitted[role]  = True

    def score(self, role: str, fv: np.ndarray) -> float:
        """
        Return anomaly score in [0, 1].
        IsolationForest returns negative scores for anomalies; we invert and
        normalise so that 1.0 = highly anomalous.
        """
        with self._lock:
            if not self._fitted.get(role):
                return 0.0          # no model yet → neutral
            scaler = self._scalers[role]
            model  = self._models[role]
        Xs  = scaler.transform(fv.reshape(1, -1))
        raw = model.score_samples(Xs)[0]   # lower = more anomalous
        # score_samples range: roughly [-0.5, 0.5] for IsolationForest
        # Map to [0, 1] with 0.5 → normal
        return float(np.clip(0.5 - raw, 0.0, 1.0))

    def predict(self, role: str, fv: np.ndarray) -> bool:
        """Return True if the sample is classified as an anomaly."""
        with self._lock:
            if not self._fitted.get(role):
                return False
            scaler = self._scalers[role]
            model  = self._models[role]
        Xs = scaler.transform(fv.reshape(1, -1))
        return int(model.predict(Xs)[0]) == -1

    def update(self, role: str, new_benign: np.ndarray) -> None:
        """Incremental refit: append new benign samples and refit."""
        with self._lock:
            fitted = self._fitted.get(role, False)
        # In practice, IsolationForest doesn't support warm_start; full refit.
        self.fit(role, new_benign)


# ---------------------------------------------------------------------------
# Multi-class attack type classifier
# ---------------------------------------------------------------------------

class AttackClassifier:
    """
    RandomForest multi-class classifier that maps feature vectors to
    attack type probabilities.
    """

    def __init__(self, n_estimators: int = 200) -> None:
        self._model  = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=12,
            class_weight="balanced",
            random_state=42,
        )
        self._scaler = StandardScaler()
        self._fitted = False
        self._classes: List[str] = []
        self._lock = threading.Lock()

    def fit(self, X: np.ndarray, y: List[str]) -> None:
        """
        Fit on labelled feature matrix.
        y contains attack type strings from ATTACK_TYPES.
        """
        y_int = np.array([ATTACK_INDEX.get(label, 0) for label in y])
        with self._lock:
            Xs = self._scaler.fit_transform(X)
            self._model.fit(Xs, y_int)
            self._classes = [
                ATTACK_TYPES[i] for i in self._model.classes_
            ]
            self._fitted = True

    def predict_proba(self, fv: np.ndarray) -> Dict[str, float]:
        """Return probability dict over attack types."""
        with self._lock:
            if not self._fitted:
                return {a: 1.0 / len(ATTACK_TYPES) for a in ATTACK_TYPES}
            Xs    = self._scaler.transform(fv.reshape(1, -1))
            probs = self._model.predict_proba(Xs)[0]
        return {self._classes[i]: float(probs[i]) for i in range(len(probs))}

    def predict(self, fv: np.ndarray) -> str:
        """Return the most likely attack type."""
        probs = self.predict_proba(fv)
        return max(probs, key=probs.get)

    @property
    def feature_importances(self) -> Optional[np.ndarray]:
        if not self._fitted:
            return None
        return self._model.feature_importances_


# ---------------------------------------------------------------------------
# One-Class SVM baseline
# ---------------------------------------------------------------------------

class OneClassSVMDetector:
    """Thin wrapper around sklearn OneClassSVM for role-level anomaly scoring."""

    def __init__(self, nu: float = 0.05, kernel: str = "rbf", gamma: str = "scale") -> None:
        self._nu     = nu
        self._kernel = kernel
        self._gamma  = gamma
        self._models: Dict[str, OneClassSVM]     = {}
        self._scalers: Dict[str, StandardScaler]  = {}
        self._fitted: Dict[str, bool]             = {}
        self._lock   = threading.Lock()

    def fit(self, role: str, X: np.ndarray) -> None:
        with self._lock:
            scaler = StandardScaler()
            Xs     = scaler.fit_transform(X)
            model  = OneClassSVM(nu=self._nu, kernel=self._kernel, gamma=self._gamma)
            model.fit(Xs)
            self._models[role]  = model
            self._scalers[role] = scaler
            self._fitted[role]  = True

    def score(self, role: str, fv: np.ndarray) -> float:
        """Return anomaly score in [0, 1]; 1 = highly anomalous."""
        with self._lock:
            if not self._fitted.get(role):
                return 0.0
            scaler = self._scalers[role]
            model  = self._models[role]
        Xs  = scaler.transform(fv.reshape(1, -1))
        raw = model.score_samples(Xs)[0]
        # raw < 0 → anomaly; normalise to [0, 1]
        return float(np.clip(-raw / max(abs(raw), 1e-6), 0.0, 1.0))

    def predict(self, role: str, fv: np.ndarray) -> bool:
        with self._lock:
            if not self._fitted.get(role):
                return False
            scaler = self._scalers[role]
            model  = self._models[role]
        Xs = scaler.transform(fv.reshape(1, -1))
        return int(model.predict(Xs)[0]) == -1


# ---------------------------------------------------------------------------
# Sequence buffer for LSTM autoencoder
# ---------------------------------------------------------------------------

class SequenceBuffer:
    """Maintains a per-xApp rolling buffer of feature vectors for the LSTM."""

    def __init__(self, seq_len: int = 20) -> None:
        self._seq_len = seq_len
        self._bufs: Dict[str, collections.deque] = {}

    def push(self, xapp_id: str, fv: np.ndarray) -> None:
        if xapp_id not in self._bufs:
            self._bufs[xapp_id] = collections.deque(maxlen=self._seq_len)
        self._bufs[xapp_id].append(fv)

    def get_sequence(self, xapp_id: str) -> Optional[np.ndarray]:
        """Return (seq_len, F) array if buffer is full, else None."""
        buf = self._bufs.get(xapp_id)
        if buf and len(buf) == self._seq_len:
            return np.stack(list(buf), axis=0)
        return None

    def ready(self, xapp_id: str) -> bool:
        buf = self._bufs.get(xapp_id)
        return buf is not None and len(buf) == self._seq_len


# ---------------------------------------------------------------------------
# Ensemble ML Detector
# ---------------------------------------------------------------------------

class MLDetector:
    """
    Ensemble anomaly detector combining:
      - Per-role IsolationForest (one-class)
      - Multi-class RandomForest attack classifier
      - LSTM Autoencoder (sequential behaviour)
      - Per-role One-Class SVM (baseline)

    Ensemble voting: weighted average of individual anomaly scores.
    Online learning: refits IsolationForest / SVM on confirmed-benign batches.
    """

    # Ensemble weights (must sum to 1)
    W_IF     = 0.35   # IsolationForest
    W_RF     = 0.25   # RandomForest attack probability
    W_LSTM   = 0.25   # LSTM autoencoder
    W_SVM    = 0.15   # One-Class SVM

    ANOMALY_THRESHOLD = 0.5   # score above this → is_anomaly = True

    def __init__(self, n_features: int, seq_len: int = 20) -> None:
        self.n_features = n_features
        self._if      = RoleIsolationForest()
        self._rf      = AttackClassifier()
        self._lstm    = LSTMAutoencoder(input_size=n_features, sequence_length=seq_len)
        self._svm     = OneClassSVMDetector()
        self._seq_buf = SequenceBuffer(seq_len=seq_len)
        self._lock    = threading.Lock()

        # Benign buffer for online learning (per role)
        self._benign_buf: Dict[str, List[np.ndarray]] = collections.defaultdict(list)
        self._online_batch = 50    # refit after this many new benign samples

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def fit_benign(
        self,
        role: str,
        X_benign: np.ndarray,
        sequences: Optional[np.ndarray] = None,
    ) -> None:
        """
        Train one-class models on benign feature matrix X_benign (N, F).
        Optionally provide sequences (N, T, F) for the LSTM autoencoder.
        """
        self._if.fit(role, X_benign)
        self._svm.fit(role, X_benign)
        if sequences is not None and len(sequences) > 0:
            self._lstm.fit(sequences)

    def fit_labelled(self, X: np.ndarray, y: List[str]) -> None:
        """Train the multi-class attack classifier on labelled data."""
        self._rf.fit(X, y)

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------

    def detect(
        self,
        xapp_id: str,
        role: str,
        fv: np.ndarray,
    ) -> MLDetectionResult:
        """
        Run all models on one feature vector and return an ensemble result.
        """
        self._seq_buf.push(xapp_id, fv)

        # --- Individual model scores ---
        if_score  = self._if.score(role, fv)
        svm_score = self._svm.score(role, fv)

        # LSTM score (only when sequence buffer is full)
        lstm_score = 0.0
        seq = self._seq_buf.get_sequence(xapp_id)
        if seq is not None:
            lstm_score = self._lstm.score(seq)

        # RF attack probabilities
        attack_probs  = self._rf.predict_proba(fv)
        rf_anom_score = 1.0 - attack_probs.get("benign", 1.0)
        predicted_type = max(attack_probs, key=attack_probs.get)

        # --- Ensemble score ---
        lstm_weight = self.W_LSTM if seq is not None else 0.0
        if_weight   = self.W_IF   + (self.W_LSTM - lstm_weight) * 0.6
        svm_weight  = self.W_SVM  + (self.W_LSTM - lstm_weight) * 0.4
        rf_weight   = self.W_RF

        total_w = if_weight + rf_weight + svm_weight + lstm_weight
        ensemble = (
            if_weight  * if_score
            + rf_weight  * rf_anom_score
            + svm_weight * svm_score
            + lstm_weight * lstm_score
        ) / max(total_w, 1e-9)

        is_anomaly = ensemble >= self.ANOMALY_THRESHOLD

        # Confidence: higher when models agree
        scores_arr = np.array([if_score, rf_anom_score, svm_score, lstm_score])
        std        = float(scores_arr.std())
        confidence = float(np.clip(1.0 - std * 2, 0.0, 1.0))

        return MLDetectionResult(
            xapp_id=xapp_id,
            timestamp=time.time(),
            is_anomaly=is_anomaly,
            anomaly_score=float(ensemble),
            attack_type=predicted_type,
            attack_probabilities=attack_probs,
            model_scores={
                "isolation_forest": if_score,
                "random_forest":    rf_anom_score,
                "lstm_autoencoder": lstm_score,
                "one_class_svm":    svm_score,
            },
            confidence=confidence,
            sequence_score=lstm_score,
        )

    # ------------------------------------------------------------------
    # Online learning
    # ------------------------------------------------------------------

    def confirm_benign(self, role: str, fv: np.ndarray) -> None:
        """
        Record a confirmed-benign sample.  Triggers incremental refit when
        enough samples have accumulated.
        """
        with self._lock:
            self._benign_buf[role].append(fv)
            if len(self._benign_buf[role]) >= self._online_batch:
                X_new = np.stack(self._benign_buf[role], axis=0)
                self._benign_buf[role] = []

        if len(X_new) >= self._online_batch:
            self._if.update(role, X_new)
            self._svm.fit(role, X_new)

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    @property
    def feature_importances(self) -> Optional[np.ndarray]:
        return self._rf.feature_importances
