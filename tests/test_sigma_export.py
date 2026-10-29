"""Unit tests for the Sigma rule converter utility."""

from pathlib import Path
import subprocess
import pytest

from scripts.export_sigma import convert_to_elastic, convert_to_kql, convert_to_splunk, parse_simple_yaml


def test_parse_simple_yaml():
    yaml_sample = """title: Test Rule
id: 1234-abcd
status: test
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4688
    CommandLine|contains:
      - '-enc'
      - '-nop'
  condition: selection
"""
    parsed = parse_simple_yaml(yaml_sample)
    assert parsed["title"] == "Test Rule"
    assert parsed["id"] == "1234-abcd"
    assert parsed["logsource"]["product"] == "windows"
    assert parsed["detection"]["selection"]["EventID"] == "4688"
    assert "-enc" in parsed["detection"]["selection"]["CommandLine|contains"]


def test_converters_output_valid_syntax():
    sample_rule = {
        "title": "Sample Conversion Test",
        "logsource": {"service": "security"},
        "detection": {
            "selection": {
                "EventID": 4688,
                "CommandLine|contains": ["-enc", "-nop"],
            },
            "condition": "selection",
        },
    }

    spl = convert_to_splunk(sample_rule)
    assert 'index=windows' in spl
    assert 'EventCode="4688"' in spl
    assert 'CommandLine="*-enc*"' in spl

    kql = convert_to_kql(sample_rule)
    assert 'SecurityEvent' in kql
    assert 'EventID == "4688"' in kql
    assert 'CommandLine contains "-enc"' in kql

    es = convert_to_elastic(sample_rule)
    assert 'event.code:4688' in es
    assert 'process.command_line:*-enc*' in es


def test_cli_export_sigma(tmp_path):
    out_dir = tmp_path / "converted_out"
    cmd = [
        "python",
        "scripts/export_sigma.py",
        "--rules-dir",
        "rules/sigma",
        "--output-dir",
        str(out_dir),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert "Successfully converted" in res.stdout
    converted_files = list(out_dir.glob("*"))
    assert len(converted_files) >= 10
