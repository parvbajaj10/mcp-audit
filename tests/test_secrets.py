import pytest

from mcp_audit.secrets import detect, is_reference, redact, shannon_entropy

FAKE_GH = "ghp_" + "A1b2C3d4" * 5  # built at runtime so scanners do not flag the repo


@pytest.mark.parametrize("value,label", [
    (FAKE_GH, "GitHub token"),
    ("AKIA" + "ABCDEFGHIJKLMNOP", "AWS access key ID"),
    ("sk-ant-api03-" + "x" * 40, "Anthropic API key"),
    ("xoxb-" + "1234567890-abcdefghij", "Slack token"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----", "Private key"),
])
def test_known_patterns(value, label):
    assert detect(value) == label


@pytest.mark.parametrize("value", [
    "${GITHUB_TOKEN}", "$TOKEN", "${env:API_KEY}", "${input:jira-token}",
    "Bearer ${GITHUB_TOKEN}", "<your-token>", "your_token_here", "changeme", "",
])
def test_references_are_not_secrets(value):
    assert is_reference(value)
    assert detect(value, "API_TOKEN") is None


def test_entropy_fallback_requires_sensitive_name():
    value = "q8Zr2LpX9vKt4MwN7bYc"
    assert detect(value, "SERVICE_API_KEY") == "High-entropy value in a credential field"
    assert detect(value, "LOG_LEVEL") is None
    assert detect("/usr/local/share/data", "TOKEN_PATH") is None


def test_redact_never_leaks_full_value():
    assert redact(FAKE_GH).startswith("ghp_")
    assert FAKE_GH not in redact(FAKE_GH)
    assert redact("short") == "...(5 chars)"


def test_entropy_bounds():
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
