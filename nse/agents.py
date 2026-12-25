# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""NSE's portable agents as files, for machines where NSE is not installed.

:meth:`nse.StimulusStream.command` and :func:`nse.core.beacons.agent_command`
carry an agent's source on the command line. Where that cannot be done (a
``systemd-run`` unit, an image built ahead of time), write the agents with
:func:`write_agents`, copy them over, and run each with its plan as the one
argument::

    python3 -I -S beacon-agent.py '{"iface": "eth0", "label": "phase-1"}'
    python3 -I -S stimulus-agent.py "$(plan from StimulusStream.agent_plan())"
    python3 -I -S shape-agent.py "$(json.dumps(stimulus.plan(probe_id)))"

Both are standard-library Python, as NSE runs them itself.
"""

from __future__ import annotations

import os
from pathlib import Path

from nse import _agents
from nse.models.artifacts import write_text_atomic

__all__ = ["write_agents"]

_FILES = {
    "stimulus": "stimulus-agent.py",
    "shape": "shape-agent.py",
    "beacon": "beacon-agent.py",
}


def write_agents(directory: str | os.PathLike[str]) -> dict[str, Path]:
    """Write ``stimulus-agent.py``, ``shape-agent.py`` and ``beacon-agent.py`` into
    *directory*; return their paths.

    The keys are ``"stimulus"``, ``"shape"`` and ``"beacon"``. The shape agent runs
    the stimuli with a shape (fragments, extension headers, TCP flags, SCTP, GRE,
    another IP protocol) with the plan of ``Stimulus.plan(probe_id)``. Existing
    files are replaced.
    """
    written = {}
    for name, filename in _FILES.items():
        path = Path(directory) / filename
        write_text_atomic(path, _agents.source(name))  # never through a link left there
        written[name] = path
    return written
