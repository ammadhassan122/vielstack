"""
MirageShield Behavioral Anomaly Detection Service.

Trains a baseline PyOD IsolationForest model on synthetic normal HTTP request
features at startup and scores incoming request feature vectors.
"""

from contextlib import asynccontextmanager
import numpy as np
from fastapi import FastAPI
from pydantic import BaseModel, Field
from pyod.models.iforest import IForest

# Feature order: [body_length, header_count, url_length, special_char_ratio]
ANOMALY_THRESHOLD = 0.7


class ScoreRequest(BaseModel):
    body_length: int = Field(..., ge=0)
    header_count: int = Field(..., ge=0)
    url_length: int = Field(..., ge=0)
    special_char_ratio: float = Field(..., ge=0.0, le=1.0)
    path: str = ""
    method: str = "GET"


class ScoreResponse(BaseModel):
    anomaly_score: float
    is_anomalous: bool


def _generate_baseline_samples(n_samples: int = 1000, seed: int = 42) -> np.ndarray:
    """Generate synthetic normal HTTP request feature vectors for baseline training."""
    rng = np.random.default_rng(seed)

    # Normal traffic: empty-to-moderate JSON/form bodies, typical HTTP/curl/browser
    # headers, concise URLs, and normal JSON/URL punctuation ratio (0.0 - 0.36).
    body_length = rng.integers(0, 800, size=n_samples)
    header_count = rng.integers(2, 22, size=n_samples)
    url_length = rng.integers(1, 120, size=n_samples)
    special_char_ratio = np.clip(rng.normal(loc=0.18, scale=0.08, size=n_samples), 0.0, 0.36)

    return np.column_stack([body_length, header_count, url_length, special_char_ratio]).astype(
        float
    )


def _train_model() -> IForest:
    model = IForest(contamination=0.05, random_state=42, n_estimators=100)
    baseline = _generate_baseline_samples()
    model.fit(baseline)
    return model


def _normalize_score(raw_probability: float) -> float:
    """Clamp probability to [0.0, 1.0] rounded to 4 decimal places."""
    return round(float(np.clip(raw_probability, 0.0, 1.0)), 4)


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.model = _train_model()
    yield


app = FastAPI(
    title="MirageShield Anomaly Detection Service",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/score", response_model=ScoreResponse)
def score_request(payload: ScoreRequest) -> ScoreResponse:
    model: IForest = app.state.model
    features = np.array(
        [
            [
                float(payload.body_length),
                float(payload.header_count),
                float(payload.url_length),
                float(payload.special_char_ratio),
            ]
        ],
        dtype=float,
    )

    # predict_proba returns [[p_inlier, p_outlier]] normalized to [0, 1].
    proba = model.predict_proba(features)
    anomaly_score = _normalize_score(proba[0][1])

    return ScoreResponse(
        anomaly_score=anomaly_score,
        is_anomalous=anomaly_score >= ANOMALY_THRESHOLD,
    )
