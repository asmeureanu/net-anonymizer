import os
import shutil

from log_anonymizer.cli import main

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "sample.log")


def test_cli_end_to_end_is_consistent_and_rerunnable(tmp_path, capsys):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    shutil.copy(FIXTURE, input_dir / "sample.log")
    output_dir = tmp_path / "output"
    mapping_path = tmp_path / "mapping.yaml"

    rc = main([
        "--input-dir", str(input_dir),
        "--output-dir", str(output_dir),
        "--mapping", str(mapping_path),
    ])
    assert rc == 0
    assert mapping_path.exists()

    out_text = (output_dir / "sample.log").read_text()
    assert "203.0.113.5" not in out_text
    assert "api.prod.example.com" not in out_text
    assert "report.csv" in out_text  # filename heuristic keeps this untouched
    assert ":443" in out_text and ":8443" in out_text and ":5432" in out_text

    lines = out_text.splitlines()
    # same client/host on lines 0 and 1 -> identical anonymized values
    assert lines[0].split("host=")[1].split(":")[0] == lines[1].split("host=")[1].split(":")[0]

    # re-running must not change already-assigned values
    rc2 = main([
        "--input-dir", str(input_dir),
        "--output-dir", str(output_dir),
        "--mapping", str(mapping_path),
    ])
    assert rc2 == 0
    out_text2 = (output_dir / "sample.log").read_text()
    assert out_text2 == out_text


def test_cli_scan_only_does_not_write_output(tmp_path):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    shutil.copy(FIXTURE, input_dir / "sample.log")
    mapping_path = tmp_path / "mapping.yaml"

    rc = main([
        "--input-dir", str(input_dir),
        "--mapping", str(mapping_path),
        "--scan-only",
    ])
    assert rc == 0
    assert mapping_path.exists()
    assert not (tmp_path / "output").exists()
