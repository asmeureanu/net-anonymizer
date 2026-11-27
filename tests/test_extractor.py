from log_anonymizer.extractor import find_matches


def _values(line, **kwargs):
    return [(kind, value) for _s, _e, kind, value in find_matches(line, **kwargs)]


def test_finds_plain_ip():
    assert _values("connect to 192.168.1.10 now") == [("ip", "192.168.1.10")]


def test_ip_with_port_leaves_port_untouched():
    matches = _values("upstream 10.2.3.4:8443 failed")
    assert matches == [("ip", "10.2.3.4")]


def test_does_not_match_version_like_numbers_with_wrong_octet_count():
    assert _values("version 2024.11.27") == []


def test_does_not_match_out_of_range_octets():
    assert _values("not an ip 999.1.1.1") == []


def test_finds_fqdn():
    assert _values("request to api.prod.example.com received") == [
        ("hostname", "api.prod.example.com")
    ]


def test_hostname_with_port_leaves_port_untouched():
    matches = _values("connecting to db.internal.corp:5432")
    assert matches == [("hostname", "db.internal.corp")]


def test_two_label_hostname_still_matches():
    assert _values("see example.com for details") == [("hostname", "example.com")]


def test_filename_with_known_extension_is_not_a_hostname():
    assert _values("wrote output to report.csv") == []
    assert _values("loaded config.yaml successfully") == []
    assert _values("traceback in app.py line 10") == []


def test_multi_dot_filename_like_token_is_still_excluded_only_by_extension_list():
    # Two-label filenames are the common case this tool guards against;
    # three+ label dotted tokens are treated as hostnames by design since
    # that's indistinguishable from a real subdomain without more context.
    assert _values("archive.backup.tar") == [("hostname", "archive.backup.tar")]


def test_extra_filename_extension_can_be_excluded():
    assert _values("schema defined in service.proto") == [
        ("hostname", "service.proto")
    ]
    assert _values("schema defined in service.proto", extra_filename_extensions=frozenset({"proto"})) == []


def test_ip_and_hostname_together_on_one_line():
    line = "client 10.0.0.5 talked to api.example.com:443"
    assert _values(line) == [("ip", "10.0.0.5"), ("hostname", "api.example.com")]


def test_no_false_match_inside_larger_token():
    # a trailing/leading word character should block the match boundary
    assert _values("x10.0.0.1y") == []
