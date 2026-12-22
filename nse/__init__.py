# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""Network Sandbox Engine: deterministic nftables testing in ephemeral netns."""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _version

from . import agents, formats, receivers, seeded_faults, stimuli, streams, vm
from .classifier import (
    Frame,
    PacketClass,
    ShapeAbsence,
    ShapeCheck,
    check_shape,
    classify,
    shape_absent,
)
from .core import beacons
from .core.mock_listener import ListenerStartError, start_listener
from .core.netns_controller import NamespaceSandbox, NetnsController
from .core.pipeline import run_test_pipeline, run_test_pipeline_report
from .core.process import IdentityError, ManagedProcess, ProcessExitedError, ProcessStartError
from .core.rule_engine import RuleEngine, RuleValidationError
from .core.scapy_injector import mac_address
from .core.sniffer import CaptureError, CaptureStartError, CaptureStateError, PCAPAsserter
from .core.trace_harvester import HarvestState, TraceHarvester
from .core.verdicts import collect_oracle_errors, reduce_verdicts
from .exposure import Allowance, Exposure, exposure
from .models.capture_report import (
    Beacon,
    BeaconSighting,
    CaptureLimits,
    CaptureReport,
    SenderClock,
    TerminalEvent,
)
from .models.clock import BootClock, ClockMap, EventMark, MappedTime
from .models.experiment_report import ExperimentReport, PositiveControl
from .models.fact import UNKNOWN, InconclusiveError, Unknown
from .models.process import EffectiveIdentity, ProcessIdentity, ProcessResult
from .models.stimulus import Endpoint, Receipt, ReceiptLog, ShapeSpec, StimulusResult
from .models.stream import Correlation, Fate, Gap, StreamAttempt, StreamLog
from .models.test_request import PacketSpec, TestRequest, TopologyType
from .models.trace_event import TraceEvent
from .ordering import Ordering, ordering
from .receivers import Receiver, ReceiverSpec, ReceiverStartError
from .stimuli import Observation, Stimulus, Window, observe, observe_window
from .streams import RunningStream, StimulusStream, StreamStartError, correlate

try:
    # Read the version from installed metadata rather than restating it here.
    # A hardcoded literal drifts from pyproject.toml silently: this constant
    # still said 2.0.0 while the package was being built as 2.1.0.
    __version__ = _version("network-sandbox-engine")
except PackageNotFoundError:  # pragma: no cover - running from a bare checkout
    __version__ = "0.0.0.dev0"

__all__ = [
    "UNKNOWN",
    "Allowance",
    "Beacon",
    "BeaconSighting",
    "BootClock",
    "CaptureError",
    "CaptureLimits",
    "CaptureReport",
    "CaptureStartError",
    "CaptureStateError",
    "ClockMap",
    "Correlation",
    "EffectiveIdentity",
    "Endpoint",
    "EventMark",
    "ExperimentReport",
    "Exposure",
    "Fate",
    "Frame",
    "Gap",
    "HarvestState",
    "IdentityError",
    "InconclusiveError",
    "ListenerStartError",
    "ManagedProcess",
    "MappedTime",
    "NamespaceSandbox",
    "NetnsController",
    "Observation",
    "Ordering",
    "PCAPAsserter",
    "PacketClass",
    "PacketSpec",
    "PositiveControl",
    "ProcessExitedError",
    "ProcessIdentity",
    "ProcessResult",
    "ProcessStartError",
    "Receipt",
    "ReceiptLog",
    "Receiver",
    "ReceiverSpec",
    "ReceiverStartError",
    "RuleEngine",
    "RuleValidationError",
    "RunningStream",
    "SenderClock",
    "ShapeAbsence",
    "ShapeCheck",
    "ShapeSpec",
    "Stimulus",
    "StimulusResult",
    "StimulusStream",
    "StreamAttempt",
    "StreamLog",
    "StreamStartError",
    "TerminalEvent",
    "TestRequest",
    "TopologyType",
    "TraceEvent",
    "TraceHarvester",
    "Unknown",
    "Window",
    "__version__",
    "agents",
    "beacons",
    "check_shape",
    "classify",
    "collect_oracle_errors",
    "correlate",
    "exposure",
    "formats",
    "mac_address",
    "observe",
    "observe_window",
    "ordering",
    "receivers",
    "reduce_verdicts",
    "run_test_pipeline",
    "run_test_pipeline_report",
    "seeded_faults",
    "shape_absent",
    "start_listener",
    "stimuli",
    "streams",
    "vm",
]
