"""soc-log-triage: defensive triage of authentication logs.

A small, standard-library-only lab tool by Abdelkader Ahmed.  It parses
Linux auth-style logs and JSON authentication events, applies transparent
threshold detection rules, and renders JSON / Markdown triage reports.

Authorized use only: run it on logs you own or are permitted to review.
"""

from .detectors import DetectorConfig, run_detectors
from .models import AuthEvent, Finding
from .parsers import parse_auth_log_text, parse_file, parse_json_text, parse_text

__version__ = "0.1.0"

__all__ = [
    "AuthEvent",
    "DetectorConfig",
    "Finding",
    "__version__",
    "parse_auth_log_text",
    "parse_file",
    "parse_json_text",
    "parse_text",
    "run_detectors",
]
