#!/usr/bin/env python3
"""Convert Sigma detection rules to industry SIEM query formats.

Translates Sigma YAML specifications into Splunk SPL, Microsoft Sentinel KQL,
and Elastic Query syntax with zero third-party dependencies.
"""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple


def parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Lightweight, robust YAML reader for standard Sigma rule structure."""
    lines = text.splitlines()
    data: Dict[str, Any] = {}
    current_key: Optional[str] = None
    sub_key: Optional[str] = None
    current_list: Optional[List[Any]] = None
    current_dict: Optional[Dict[str, Any]] = None

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Skip blanks and comments
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(line) - len(line.lstrip(" "))

        if indent == 0 and ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = v.strip()
            current_key = k
            sub_key = None
            current_list = None
            current_dict = None

            if v:
                data[k] = v.strip("'\"")
            else:
                # Could be starting a list or dict
                pass

        elif indent == 2 and ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = v.strip()
            sub_key = k

            if current_key not in data or not isinstance(data[current_key], dict):
                data[current_key] = {}
            if v:
                data[current_key][k] = v.strip("'\"")
            else:
                data[current_key][k] = []
                current_list = data[current_key][k]

        elif indent == 2 and stripped.startswith("- "):
            val = stripped[2:].strip().strip("'\"")
            if current_key not in data or not isinstance(data[current_key], list):
                data[current_key] = []
            data[current_key].append(val)

        elif indent == 4 and ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = v.strip()
            if current_key and sub_key:
                if not isinstance(data[current_key][sub_key], dict):
                    data[current_key][sub_key] = {}
                if v:
                    data[current_key][sub_key][k] = v.strip("'\"")
                else:
                    data[current_key][sub_key][k] = []

        elif indent >= 4 and stripped.startswith("- "):
            val = stripped[2:].strip().strip("'\"")
            if current_key and sub_key:
                target = data[current_key].get(sub_key)
                if isinstance(target, list):
                    target.append(val)
                elif isinstance(target, dict):
                    # Find last key added
                    last_k = list(target.keys())[-1]
                    if isinstance(target[last_k], list):
                        target[last_k].append(val)

        elif indent >= 6 and stripped.startswith("- "):
            val = stripped[2:].strip().strip("'\"")
            if current_key and sub_key:
                target = data[current_key].get(sub_key)
                if isinstance(target, dict):
                    last_k = list(target.keys())[-1]
                    if isinstance(target[last_k], list):
                        target[last_k].append(val)

        i += 1

    return data


def convert_to_splunk(sigma: Dict[str, Any]) -> str:
    """Convert Sigma rule data to a Splunk SPL query."""
    title = sigma.get("title", "Untitled Detection")
    detection = sigma.get("detection", {})
    logsource = sigma.get("logsource", {})
    service = logsource.get("service", "security").lower()

    if service == "system":
        source_filter = 'source="WinEventLog:System"'
    elif service == "powershell":
        source_filter = 'source="WinEventLog:Microsoft-Windows-PowerShell/Operational"'
    else:
        source_filter = 'source="WinEventLog:Security"'

    filter_clauses: List[str] = [source_filter]

    # Process selections
    for sel_name, sel_data in detection.items():
        if sel_name == "condition" or not isinstance(sel_data, dict):
            continue

        is_filter = sel_name.startswith("filter")

        for key, val in sel_data.items():
            field_name = key.split("|")[0]
            modifier = key.split("|")[1] if "|" in key else "exact"

            # EventCode mapping
            if field_name.lower() == "eventid":
                field_name = "EventCode"

            if isinstance(val, list):
                if modifier in ("contains", "endswith"):
                    sub = " OR ".join(f'{field_name}="*{item}*"' for item in val)
                else:
                    sub = " OR ".join(f'{field_name}="{item}"' for item in val)
                clause = f"({sub})"
            else:
                if modifier in ("contains", "endswith"):
                    clause = f'{field_name}="*{val}*"'
                else:
                    clause = f'{field_name}="{val}"'

            if is_filter:
                filter_clauses.append(f"NOT {clause}")
            else:
                filter_clauses.append(clause)

    return f"index=windows {' '.join(filter_clauses)}"


def convert_to_kql(sigma: Dict[str, Any]) -> str:
    """Convert Sigma rule data to Microsoft Sentinel KQL query."""
    detection = sigma.get("detection", {})
    logsource = sigma.get("logsource", {})
    service = logsource.get("service", "security").lower()

    table_name = "SecurityEvent" if service == "security" else "Event"
    where_conditions: List[str] = []

    for sel_name, sel_data in detection.items():
        if sel_name == "condition" or not isinstance(sel_data, dict):
            continue

        is_filter = sel_name.startswith("filter")

        for key, val in sel_data.items():
            field_name = key.split("|")[0]
            modifier = key.split("|")[1] if "|" in key else "exact"

            if isinstance(val, list):
                if modifier == "contains":
                    sub = " or ".join(f'{field_name} contains "{item}"' for item in val)
                elif modifier == "endswith":
                    sub = " or ".join(f'{field_name} endswith "{item}"' for item in val)
                else:
                    items_str = ", ".join(f'"{item}"' for item in val)
                    sub = f"{field_name} in ({items_str})"
                cond = f"({sub})"
            else:
                if modifier == "contains":
                    cond = f'{field_name} contains "{val}"'
                elif modifier == "endswith":
                    cond = f'{field_name} endswith "{val}"'
                else:
                    cond = f'{field_name} == "{val}"'

            if is_filter:
                where_conditions.append(f"not({cond})")
            else:
                where_conditions.append(cond)

    where_expr = " and ".join(where_conditions)
    return f"{table_name}\n| where {where_expr}"


def convert_to_elastic(sigma: Dict[str, Any]) -> str:
    """Convert Sigma rule data to Elastic Query DSL / Lucene syntax."""
    detection = sigma.get("detection", {})
    clauses: List[str] = []

    field_map = {
        "eventid": "event.code",
        "commandline": "process.command_line",
        "newprocessname": "process.executable",
        "parentprocessname": "process.parent.executable",
        "targetusername": "user.name",
        "imagepath": "process.executable",
        "taskcontent": "windows.task.content",
    }

    for sel_name, sel_data in detection.items():
        if sel_name == "condition" or not isinstance(sel_data, dict):
            continue

        is_filter = sel_name.startswith("filter")

        for key, val in sel_data.items():
            raw_field = key.split("|")[0]
            field_name = field_map.get(raw_field.lower(), raw_field)
            modifier = key.split("|")[1] if "|" in key else "exact"

            if isinstance(val, list):
                if modifier in ("contains", "endswith"):
                    sub = " OR ".join(f'{field_name}:*{item}*' for item in val)
                else:
                    sub = " OR ".join(f'{field_name}:{item}' for item in val)
                clause = f"({sub})"
            else:
                if modifier in ("contains", "endswith"):
                    clause = f'{field_name}:*{val}*'
                else:
                    clause = f'{field_name}:{val}'

            if is_filter:
                clauses.append(f"NOT {clause}")
            else:
                clauses.append(clause)

    return " AND ".join(clauses)


def main():
    parser = argparse.ArgumentParser(description="Export Sigma rules to SIEM query languages.")
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("rules/sigma"),
        help="Directory containing Sigma YAML files",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("rules/converted"),
        help="Directory to output converted queries",
    )
    parser.add_argument(
        "--target",
        choices=["splunk", "kql", "elastic", "all"],
        default="all",
        help="Target SIEM platform (default: all)",
    )

    args = parser.parse_args()

    if not args.rules_dir.exists():
        print(f"[-] Rules directory not found: {args.rules_dir}")
        sys.exit(1)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    sigma_files = sorted(list(args.rules_dir.glob("*.yml")) + list(args.rules_dir.glob("*.yaml")))

    if not sigma_files:
        print(f"[-] No Sigma YAML files found in {args.rules_dir}")
        sys.exit(1)

    print(f"[*] Found {len(sigma_files)} Sigma rule(s) in {args.rules_dir}...")

    total_converted = 0
    targets = ["splunk", "kql", "elastic"] if args.target == "all" else [args.target]

    for fpath in sigma_files:
        raw_text = fpath.read_text(encoding="utf-8")
        data = parse_simple_yaml(raw_text)
        stem = fpath.stem

        title = data.get("title", stem)
        rule_id = data.get("id", "N/A")
        tags = data.get("tags", [])
        tags_str = ", ".join(tags) if isinstance(tags, list) else str(tags)

        header = (
            f"// ============================================================================\n"
            f"// Rule Title: {title}\n"
            f"// Sigma ID:   {rule_id}\n"
            f"// Source:     {fpath.name}\n"
            f"// ATT&CK:     {tags_str}\n"
            f"// Generated:  {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}\n"
            f"// ============================================================================\n\n"
        )

        for target in targets:
            if target == "splunk":
                query = convert_to_splunk(data)
                ext = "spl"
            elif target == "kql":
                query = convert_to_kql(data)
                ext = "kql"
            else:
                query = convert_to_elastic(data)
                ext = "es.txt"

            out_file = args.output_dir / f"{stem}.{ext}"
            out_file.write_text(header + query + "\n", encoding="utf-8")
            total_converted += 1

    print(f"[+] Successfully converted {len(sigma_files)} rules into {total_converted} target queries in {args.output_dir}.")


if __name__ == "__main__":
    main()
