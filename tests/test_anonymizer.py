import os

from log_anonymizer.anonymizer import anonymize_file, anonymize_line, iter_log_files
from log_anonymizer.mapping import MappingStore


def test_anonymize_line_replaces_ip_and_hostname_consistently(tmp_path):
    store = MappingStore.load(str(tmp_path / "mapping.yaml"))

    line1 = "2026-11-27 10:00:00 client=10.0.0.5 host=api.example.com:443 status=200\n"
    line2 = "2026-11-27 10:00:01 client=10.0.0.5 host=api.example.com:8080 status=500\n"

    out1 = anonymize_line(line1, store)
    out2 = anonymize_line(line2, store)

    assert "10.0.0.5" not in out1
    assert "api.example.com" not in out1

    ip_anon = store.doc["ips"]["10.0.0.5"]
    host_anon = store.doc["hostnames"]["api.example.com"]

    assert f"client={ip_anon} host={host_anon}:443" in out1
    # same IP/host -> same replacement on a later line; ports untouched
    assert f"client={ip_anon} host={host_anon}:8080" in out2


def test_anonymize_file_streams_and_mirrors_content(tmp_path):
    input_path = tmp_path / "in.log"
    output_path = tmp_path / "out" / "in.log"
    input_path.write_text(
        "connect 192.168.1.1 to db.internal.corp:5432\n"
        "connect 192.168.1.1 to db.internal.corp:5432\n"
    )

    store = MappingStore.load(str(tmp_path / "mapping.yaml"))
    anonymize_file(str(input_path), str(output_path), store)

    out_lines = output_path.read_text().splitlines()
    assert len(out_lines) == 2
    assert out_lines[0] == out_lines[1]
    assert "192.168.1.1" not in out_lines[0]
    assert "db.internal.corp" not in out_lines[0]
    assert ":5432" in out_lines[0]


def test_anonymize_file_scan_only_updates_mapping_without_output(tmp_path):
    input_path = tmp_path / "in.log"
    input_path.write_text("visit 10.1.1.1 at web.example.com\n")

    store = MappingStore.load(str(tmp_path / "mapping.yaml"))
    anonymize_file(str(input_path), None, store)

    assert "10.1.1.1" in store.doc["ips"]
    assert "web.example.com" in store.doc["hostnames"]


def test_rerun_with_edited_mapping_changes_output_consistently(tmp_path):
    input_path = tmp_path / "in.log"
    input_path.write_text("ping db.example.com\n")
    mapping_path = str(tmp_path / "mapping.yaml")
    output_path = tmp_path / "out.log"

    store1 = MappingStore.load(mapping_path)
    anonymize_file(str(input_path), str(output_path), store1)
    store1.save()
    assert output_path.read_text().strip() == "ping server1"

    # user edits the mapping file by hand
    from log_anonymizer.mapping import load_document, save_document

    doc = load_document(mapping_path)
    doc["hostnames"]["db.example.com"] = "payments-db"
    save_document(mapping_path, doc)

    store2 = MappingStore.load(mapping_path)
    anonymize_file(str(input_path), str(output_path), store2)
    assert output_path.read_text().strip() == "ping payments-db"


def test_iter_log_files_is_recursive_and_sorted(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "2.log").write_text("x")
    (tmp_path / "1.log").write_text("x")

    files = iter_log_files(str(tmp_path))
    rel = [os.path.relpath(f, tmp_path) for f in files]
    assert rel == ["1.log", os.path.join("a", "2.log")]  # sorted by full path
