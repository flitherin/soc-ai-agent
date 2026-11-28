class AnalystError(Exception):
    """Base error for expected application failures."""


class ConfigurationError(AnalystError):
    """Invalid application configuration."""


class ValidationError(AnalystError):
    """Input data cannot be normalized or validated."""


class LLMError(AnalystError):
    """An LLM provider request failed."""


class BudgetExceededError(LLMError):
    """Configured LLM budget is exhausted."""
