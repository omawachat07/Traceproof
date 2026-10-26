"""TraceProof Parser Exception Definitions."""


class EventParsingError(Exception):
    """Base exception for all event parsing errors."""


class MissingFieldError(EventParsingError):
    """Raised when a mandatory normalized field is missing from the input."""

    def __init__(self, field_name: str):
        super().__init__(f"Missing required field: '{field_name}'")
        self.field_name = field_name


class InvalidFieldError(EventParsingError):
    """Raised when an event field has an invalid type, format, or value."""

    def __init__(self, field_name: str, message: str):
        super().__init__(f"Invalid value for field '{field_name}': {message}")
        self.field_name = field_name
        self.details = message


class TimestampParsingError(InvalidFieldError):
    """Raised when timestamp cannot be parsed into a valid UTC datetime."""

    def __init__(self, raw_timestamp: object, reason: str = ""):
        msg = f"Unable to parse timestamp '{raw_timestamp}'"
        if reason:
            msg += f" ({reason})"
        super().__init__("timestamp", msg)
        self.raw_timestamp = raw_timestamp
