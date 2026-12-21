"""EffectGate — Effect-based transactional execution gate for AI coding agents."""
from .gate import EffectGate
from .models import Effect, EffectScope, EffectVerdict, PolicyConfig, RunResult

__version__ = "0.2.0"

__all__ = [
    "Effect",
    "EffectGate",
    "EffectScope",
    "EffectVerdict",
    "PolicyConfig",
    "RunResult",
    "__version__",
]
