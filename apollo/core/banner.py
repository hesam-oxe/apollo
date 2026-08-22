"""Console banner for Apollo (rendered to stderr so stdout stays machine-readable)."""

from __future__ import annotations

import sys

import apollo

BANNER = r"""
      _         _
     / \   _ __| | _____ _ __
    / _ \ | '__| |/ / _ \ '_ \
   / ___ \| |  |   <  __/ | | |
  /_/   \_\_|  |_|\_\___|_| |_|

  APOLLO v{version} — by {author}
  {tagline}
"""


def render_banner(width: int = 62) -> str:
    line = "=" * width
    body = BANNER.format(
        version=apollo.__version__,
        author=apollo.__author__,
        tagline=apollo.__tagline_fa__,
    )
    return f"{line}{body}{line}"


def print_banner() -> None:
    out = sys.stderr
    print(render_banner(), file=out)
    print(
        "Safety mode: scope-enforced | consent-gated | evidence-based findings\n"
        f"Ethical use notice: scan ONLY systems you are authorized to test.\n",
        file=out,
    )
