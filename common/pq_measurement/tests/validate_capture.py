#!/usr/bin/env python3
"""Validate captured real OTLP round trips against the published common measurement schema.

Requires jsonschema (test tooling only). Run the Rust tests with
PQ_MEASUREMENT_HOOK_CAPTURE=/tmp/pq-hooks.json, then pass that file here.
"""
import argparse
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from metadata import check_metadata, check_metadata_sequence
from cl_metadata import check as check_cl
from cl_readiness import check_readiness_sequence as check_cl_sequence


def validate_metadata_fixtures(validator):
    cases = json.loads((Path(__file__).parent / "fixtures/conformance-metadata.json").read_text())
    for case in cases["valid"]:
        validator.validate(case["record"])
        check_metadata(case["record"])
    for case in cases["invalid"]:
        try:
            validator.validate(case["record"])
            check_metadata(case["record"])
        except (ValidationError, ValueError):
            pass
        else:
            raise AssertionError(f"Invalid metadata accepted: {case['name']}")
    for group in ("valid_sequences", "invalid_sequences"):
        for case in cases[group]:
            for record in case["records"]:
                validator.validate(record)
                check_metadata(record)
            try:
                result = check_metadata_sequence(case["records"])
            except ValueError:
                assert group == "invalid_sequences", case["name"]
            else:
                assert group == "valid_sequences", case["name"]
                for field in ("unresolved_receipts", "unresolved_contexts"):
                    if "expected_" + field in case:
                        assert result[field] == case["expected_" + field], case["name"]
    print(f"Metadata fixtures: {len(cases['valid'])} valid, {len(cases['invalid'])} invalid rejected, "
          f"{len(cases['valid_sequences'])} valid joins, {len(cases['invalid_sequences'])} invalid joins rejected")


def validate_duty_fixtures(validator):
    """Check the shared duty timing shapes and signed target-relative offsets."""
    cases = json.loads((Path(__file__).parent / "fixtures/conformance-duty.json").read_text())
    for case in cases["valid"]:
        schedules = {}
        for record in case["records"]:
            validator.validate(record)
            data = record["data"]
            key = (data["duty"]["process_id"], data["duty"]["id"], data["revision"])
            if record["event_name"] == "pq.duty_scheduled":
                schedules[key] = data
        completed = next(r["data"] for r in case["records"] if r["event_name"] == "pq.duty_completed")
        key = (completed["duty"]["process_id"], completed["duty"]["id"], completed["revision"])
        scheduled = schedules.get(key)
        delay = None
        if scheduled is not None and completed["outcome"] == "published":
            delay = str(int(completed["published_at"]["unix_ns"]) - int(scheduled["scheduled_publish_unix_ns"]))
        assert delay == case["expected_publication_delay_ns"], case["name"]
    for case in cases["invalid"]:
        assert not validator.is_valid(case["record"]), case["name"]
    print(f"Duty fixtures: {len(cases['valid'])} valid timing cases, {len(cases['invalid'])} invalid shapes rejected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", nargs="+", type=Path)
    args = parser.parse_args()
    schema = json.loads((Path(__file__).parent / "fixtures/schema.json").read_text())
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    validate_metadata_fixtures(validator)
    validate_duty_fixtures(validator)
    for path in args.captures:
        records = json.loads(path.read_text())
        for index, record in enumerate(records):
            if record["event_name"].startswith("eth.cl."):
                check_cl(record)
                continue
            errors = list(validator.iter_errors(record))
            if errors:
                raise SystemExit(f"{path}:{index}: {record['event_name']}: " + "; ".join(e.message for e in errors))
            check_metadata(record)
        joins = check_metadata_sequence([r for r in records if r["event_name"].startswith("pq.")])
        cl_joins = check_cl_sequence([r for r in records if r["event_name"].startswith("eth.cl.")])
        print(f"  CL joins: {cl_joins}")
        print(f"{path}: {len(records)} canonical records valid")
        print(f"  Observed metadata joins: {joins}")


if __name__ == "__main__":
    main()
