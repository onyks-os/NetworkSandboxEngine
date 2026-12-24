#!/usr/bin/env python3
# Copyright (c) 2026 onyks
# SPDX-License-Identifier: MIT
"""Atheris entry point for fuzzing/targets.py."""

import sys

import atheris

# Coverage of NSE only: Scapy's would drown it.
with atheris.instrument_imports(include=["nse"]):
    from fuzzing.targets import exercise_bytes

if __name__ == "__main__":
    atheris.Setup(sys.argv, exercise_bytes)
    atheris.Fuzz()
