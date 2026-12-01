"""Pydantic request/response models (input validation)."""
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field, IPvAnyAddress, model_validator


class PredictRequest(BaseModel):
    features: Dict[str, float] = Field(..., description="Exactly the 32 packet-compatible flow features")


class PredictResponse(BaseModel):
    is_malicious: bool
    malicious_probability: float
    attack_category: str
    threshold: float


class FlowIn(BaseModel):
    src_ip: Optional[IPvAnyAddress] = None
    dst_ip: Optional[IPvAnyAddress] = None
    src_port: Optional[int] = Field(None, ge=0, le=65535)
    dst_port: Optional[int] = Field(None, ge=0, le=65535)
    protocol: Optional[Literal["TCP", "UDP", "ICMP", "OTHER"]] = None
    features: Dict[str, float]


class SimSpec(BaseModel):
    scenario: Literal["mixed", "Normal", "DoS", "DDoS", "PortScan", "BruteForce", "Botnet"] = "mixed"
    count: int = Field(50, ge=1, le=1000)
    seed: Optional[int] = None


class AnalyzeRequest(BaseModel):
    flows: Optional[List[FlowIn]] = Field(None, max_length=5000)
    simulate: Optional[SimSpec] = None

    @model_validator(mode="after")
    def _exactly_one(self):
        if (self.flows is None) == (self.simulate is None):
            raise ValueError("Provide exactly one of 'flows' or 'simulate'")
        if self.flows is not None and len(self.flows) == 0:
            raise ValueError("'flows' must not be empty")
        return self
