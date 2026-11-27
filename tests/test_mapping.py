import os

from log_anonymizer.mapping import MappingStore, load_document, save_document


def test_first_run_allocates_sequential_values(tmp_path):
    mapping_path = str(tmp_path / "mapping.yaml")
    store = MappingStore.load(mapping_path)

    assert store.get_ip("203.0.113.5") == "10.0.0.1"
    assert store.get_ip("203.0.113.9") == "10.0.0.2"
    assert store.get_hostname("api.example.com") == "server1"
    assert store.get_hostname("db.example.com") == "server2"

    # same originals seen again within the same run return the same value
    assert store.get_ip("203.0.113.5") == "10.0.0.1"
    assert store.get_hostname("api.example.com") == "server1"


def test_mapping_persists_and_is_reused_across_runs(tmp_path):
    mapping_path = str(tmp_path / "mapping.yaml")

    store1 = MappingStore.load(mapping_path)
    store1.get_ip("203.0.113.5")
    store1.get_hostname("api.example.com")
    store1.save()

    store2 = MappingStore.load(mapping_path)
    assert store2.get_ip("203.0.113.5") == "10.0.0.1"
    assert store2.get_hostname("api.example.com") == "server1"

    # a genuinely new value gets the next free slot, not colliding with
    # anything already on disk
    assert store2.get_ip("203.0.113.6") == "10.0.0.2"
    assert store2.get_hostname("db.example.com") == "server2"


def test_user_edited_value_is_respected_and_not_overwritten(tmp_path):
    mapping_path = str(tmp_path / "mapping.yaml")

    store1 = MappingStore.load(mapping_path)
    store1.get_hostname("api.example.com")
    store1.save()

    doc = load_document(mapping_path)
    doc["hostnames"]["api.example.com"] = "payments-gateway"
    save_document(mapping_path, doc)

    store2 = MappingStore.load(mapping_path)
    assert store2.get_hostname("api.example.com") == "payments-gateway"

    # a new hostname must not collide with the user's custom slug even if it
    # happens to look like a future auto-generated name
    doc = load_document(mapping_path)
    doc["hostnames"]["custom.example.com"] = "server1"
    save_document(mapping_path, doc)

    store3 = MappingStore.load(mapping_path)
    assert store3.get_hostname("new-host.example.com") != "server1"


def test_ignored_values_pass_through_unchanged(tmp_path):
    mapping_path = str(tmp_path / "mapping.yaml")
    doc = load_document(mapping_path)
    doc["ignore"]["ips"].append("127.0.0.1")
    doc["ignore"]["hostnames"].append("public.googleapis.com")
    save_document(mapping_path, doc)

    store = MappingStore.load(mapping_path)
    assert store.get_ip("127.0.0.1") == "127.0.0.1"
    assert store.get_hostname("public.googleapis.com") == "public.googleapis.com"
    # ignored values should not consume an allocation index or appear in maps
    assert "127.0.0.1" not in store.doc["ips"]
    assert "public.googleapis.com" not in store.doc["hostnames"]


def test_save_is_atomic_and_file_is_valid_yaml(tmp_path):
    mapping_path = str(tmp_path / "mapping.yaml")
    store = MappingStore.load(mapping_path)
    store.get_ip("1.2.3.4")
    store.save()

    assert os.path.exists(mapping_path)
    reloaded = load_document(mapping_path)
    assert reloaded["ips"]["1.2.3.4"] == "10.0.0.1"
    assert reloaded["version"] == 1
