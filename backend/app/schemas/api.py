from datetime import datetime
from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    display_name: str = Field(default="NEXUS User", max_length=100)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(ORMModel):
    id: int
    email: str
    display_name: str
    is_active: bool
    retention_days: int
    autonomous_enabled: bool
    created_at: datetime


class URLAnalysisRequest(BaseModel):
    url: str = Field(max_length=2048)
    redirect_chain: list[str] = Field(default_factory=list, max_length=20)


class AnalysisResponse(BaseModel):
    domain: str
    classification: str
    risk_score: float
    confidence: float
    confidence_basis: str
    explanation: str
    evidence: list[str]
    indicators: list[str]
    reputation: dict
    url_features: dict
    tls: dict
    similar_domains: list[str]
    redirect_analysis: dict
    threat_status: str
    model_prediction: dict | None = None
    certificate: dict | None = None
    evidence_correlation: dict | None = None


class ContentAnalysisRequest(BaseModel):
    text: str = Field(min_length=1, max_length=50000)
    question: str | None = Field(default=None, max_length=1000)
    allow_external_processing: bool = False


class ContentAnalysisResponse(BaseModel):
    summary: str
    keywords: list[str]
    answer: str
    topics: list[str]
    key_information: list[str]
    entities: dict
    prompt_injection_detected: bool
    provider: str
    security_warnings: list[str]


class ContentComparisonRequest(BaseModel):
    first_text: str = Field(min_length=1, max_length=50000)
    second_text: str = Field(min_length=1, max_length=50000)


class AssistantRequest(BaseModel):
    question: str = Field(min_length=1, max_length=1000)
    url: str | None = Field(default=None, max_length=2048)
    text: str | None = Field(default=None, max_length=50000)
    allow_external_processing: bool = False

    @model_validator(mode="after")
    def require_evidence_source(self):
        if not self.url and not self.text:
            raise ValueError("Provide a URL or webpage text so the assistant can ground its answer.")
        return self


class ModelFeedbackRequest(BaseModel):
    url: str = Field(max_length=2048)
    actual_label: int = Field(ge=0, le=1)


class BrowserEventRequest(BaseModel):
    event_type: str = Field(max_length=50)
    url: str | None = Field(default=None, max_length=2048)
    title: str | None = Field(default=None, max_length=500)
    deduplication_key: str | None = Field(default=None, max_length=255)
    payload: dict = Field(default_factory=dict)


class ActionRequest(BaseModel):
    action_type: str = Field(max_length=100)
    target: str = Field(max_length=500)


class PrivacySettingsRequest(BaseModel):
    retention_days: int = Field(default=90, ge=7, le=365)
    autonomous_enabled: bool = False


class NotificationReadRequest(BaseModel):
    read: bool = True
