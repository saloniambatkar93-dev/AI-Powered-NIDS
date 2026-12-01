"""FastAPI backend. Swagger UI at /docs.   uvicorn nids.api.main:app --reload"""
from typing import Optional

from fastapi import Depends, FastAPI, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from nids.db import queries
from nids.db.session import get_session
from nids.detection.detector import Detector, ModelNotLoadedError, load_detector
from nids.detection.service import analyze_records
from nids.features.feature_schema import FeatureMismatchError
from nids.monitoring.simulator import simulate_records
from nids.reports.export import build_pdf, logs_to_csv
from .schemas import AnalyzeRequest, PredictRequest, PredictResponse

app = FastAPI(title="AI-Powered NIDS API", version="1.0.0",
              description="Detection and monitoring only. The system never blocks traffic.")


def get_db():
    s = get_session()
    try:
        yield s
    finally:
        s.close()


def get_detector() -> Detector:
    return load_detector()


@app.exception_handler(ModelNotLoadedError)
async def _no_model(_: Request, exc: ModelNotLoadedError):
    return JSONResponse(status_code=503, content={"detail": str(exc)})


@app.exception_handler(FeatureMismatchError)
async def _bad_features(_: Request, exc: FeatureMismatchError):
    return JSONResponse(status_code=422, content={"detail": str(exc)})


@app.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    try:
        load_detector()
        model = True
    except ModelNotLoadedError:
        model = False
    return {"status": "ok", "model_loaded": model, "database": "ok"}


@app.post("/predict", response_model=PredictResponse)
def predict(req: PredictRequest, det: Detector = Depends(get_detector)):
    """Classify one flow feature vector. Nothing is stored."""
    return det.predict(req.features)[0]


@app.post("/analyze-traffic")
def analyze_traffic(req: AnalyzeRequest, det: Detector = Depends(get_detector), db: Session = Depends(get_db)):
    """Analyze flows (or run simulated traffic), store logs/alerts, return per-flow results."""
    if req.simulate:
        records = simulate_records(req.simulate.scenario, req.simulate.count, req.simulate.seed)
    else:
        records = [dict(src_ip=str(f.src_ip) if f.src_ip else None, dst_ip=str(f.dst_ip) if f.dst_ip else None,
                        src_port=f.src_port, dst_port=f.dst_port, protocol=f.protocol, features=f.features)
                   for f in req.flows]
    results = analyze_records(db, det, records)
    n_mal = sum(r["is_malicious"] for r in results)
    return {"analyzed": len(results), "malicious": n_mal, "normal": len(results) - n_mal, "results": results}


@app.get("/alerts")
def alerts(limit: int = Query(100, ge=1, le=1000), severity: Optional[str] = Query(None, pattern="^(Low|Medium|High|Critical)$"),
           db: Session = Depends(get_db)):
    return queries.recent_alerts(db, limit, severity)


@app.get("/traffic-logs")
def traffic_logs(limit: int = Query(100, ge=1, le=5000), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    return queries.recent_logs(db, limit, offset)


@app.get("/statistics")
def statistics(db: Session = Depends(get_db)):
    return queries.statistics(db)


@app.get("/model-performance")
def model_performance(db: Session = Depends(get_db)):
    return queries.model_performance(db)


@app.get("/reports/csv")
def report_csv(db: Session = Depends(get_db)):
    data = logs_to_csv(queries.recent_logs(db, 5000))
    return Response(data, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=nids_logs.csv"})


@app.get("/reports/pdf")
def report_pdf(db: Session = Depends(get_db)):
    pdf = build_pdf(queries.statistics(db), queries.recent_alerts(db, 30))
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=nids_report.pdf"})
