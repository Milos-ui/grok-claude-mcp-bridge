from mcp_bridge.redact import MASK, Redactor, load_known_secrets


def test_known_token_formats_are_masked():
    r = Redactor()
    samples = [
        "sk-" + "a1" * 12,
        "ghp_" + "B" * 36,
        "github_pat_" + "c" * 30,
        "AKIA? AIza" + "d" * 35,
        "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12,
        "Authorization: Bearer " + "z" * 30,
    ]
    for s in samples:
        assert MASK in r(s), s


def test_private_key_block_is_masked():
    begin = "-----BEGIN OPENSSH PRIVATE " + "KEY-----"
    end = "-----END OPENSSH PRIVATE " + "KEY-----"
    out = Redactor()(f"before\n{begin}\nabc123\n{end}\nafter")
    assert "abc123" not in out and "before" in out and "after" in out


def test_assignment_keeps_key_name():
    out = Redactor()('db_password = "' + 's3cret-' + 'value"')
    assert "s3cret-value" not in out
    assert "db_password" in out


def test_known_secret_values(tmp_path):
    f = tmp_path / "secrets.env"
    f.write_text("# comment\nSERVICE_TOKEN=known-value-123\nplain-secret-line\nshort=abc\n")
    known = load_known_secrets([f, tmp_path / "missing"])
    assert "known-value-123" in known and "plain-secret-line" in known and "abc" not in known
    out = Redactor(known)("x known-value-123 y plain-secret-line")
    assert "known-value-123" not in out and "plain-secret-line" not in out


def test_ordinary_text_unchanged():
    text = "The quick brown fox jumps over 123 lazy dogs."
    assert Redactor()(text) == text
