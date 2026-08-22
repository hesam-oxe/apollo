"""Apollo — a safe, honest, powerful web security testing framework.

آپولو — ابزار حقیقت و نور

Author : Hesam Jamali
Version: 1.0.0
License: Apache-2.0

Safety invariants (enforced in code, not policy):
  1. Every HTTP request is scope-checked; out-of-scope is impossible.
  2. Active/auth/data-extraction capabilities require explicit consent.
  3. All file writes go through SafeWriter (no path traversal).
  4. No destructive functionality exists (anti-forensics, persistence,
     fork bombs and disk wipes were removed by design).
  5. Findings are evidence-based and verified; fabricated or simulated
     data is forbidden.
"""

__version__ = "1.0.0"
__author__ = "Hesam Jamali"
__tagline_fa__ = "آپولو — ابزار حقیقت و نور"
__tagline_en__ = "Apollo — the tool of truth and light"

from apollo.core.models import Finding, ScanSummary, Severity  # noqa: F401
from apollo.core.scope import Scope, ScopeViolation, validate_target_url  # noqa: F401
