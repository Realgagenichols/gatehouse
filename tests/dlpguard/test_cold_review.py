"""Cold security review (2026-11-19): literals the read guard missed, and an XDG mismatch
that let the agent rewrite the read-guard policy outside the protected directory."""

import pytest

from gatehouse.dlpguard import evaluate_read
from gatehouse.dlpguard.core.config import config_dir

SECRET = "Sup3rS3cret!9x"
API = "a1B2c3D4e5F6g7H8i9J0kLmN"


@pytest.mark.regression
@pytest.mark.parametrize(("name", "text"), [
    ("db.go", f'dbPassword := "{SECRET}"\n'),
    ("db.ts", f'const dbPassword: string = "{SECRET}";\n'),
    ("db.py", f'db_password: str = "{SECRET}"\n'),
    ("Api.kt", f'val apiKey: String = "{API}"\n'),
    ("run.sh", f'PASSWORD="%{SECRET}"\n'),
    ("run.sh", f'PASSWORD="${{DB_PASS:-{SECRET}}}"\n'),
])
def test_common_source_spellings_of_a_literal_are_restricted(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text)
    assert evaluate_read(path).tier == "restricted", text


@pytest.mark.regression
@pytest.mark.parametrize(("name", "text"), [
    ("db.go", 'dbPassword := os.Getenv("DB_PASSWORD")\n'),
    ("db.ts", "const dbPassword: string = process.env.DB_PASSWORD;\n"),
    ("db.py", 'db_password: str = os.environ["DB_PASSWORD"]\n'),
    ("run.sh", 'PASSWORD="${DB_PASS}"\n'),
    ("app.py", 'log.info("password=%s", masked)\n'),
    ("app.py", 'query = "password=%(pw)s"\n'),
])
def test_references_in_the_same_syntax_are_not(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text)
    assert evaluate_read(path).tier != "restricted", text


@pytest.mark.regression
def test_config_dir_honours_xdg_config_home(tmp_path, monkeypatch):
    """Self-protection guards $XDG_CONFIG_HOME/gatehouse; the policy must live there too."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert config_dir() == tmp_path / "xdg" / "gatehouse"
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/ignored")
    assert config_dir().name == "gatehouse" and config_dir().parent.name == ".config"


@pytest.mark.regression
def test_aws_documentation_keys_are_not_secrets_but_real_shaped_keys_are(tmp_path):
    """CI: README quoting AWS's documented example key made the read guard ask on it."""
    doc = tmp_path / "notes.md"
    doc.write_text("Never blocked: `AKIAIOSFODNN7EXAMPLE`, "
                   "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")
    assert evaluate_read(doc).tier != "restricted"
    real = tmp_path / "creds.md"
    real.write_text("key AKIAIOSFODNN7REALKEY\n")
    assert evaluate_read(real).restricted_by_values


@pytest.mark.regression
@pytest.mark.parametrize(("ssn", "real"), [
    ("123-45-6789", False), ("078-05-1120", False), ("000-12-3456", False),
    ("666-12-3456", False), ("912-34-5678", False), ("512-00-5678", False),
    ("512-34-0000", False), ("512-34-5678", True),
])
def test_read_guard_and_firewall_agree_on_which_ssns_are_real(tmp_path, ssn, real):
    """UX re-check N6: the firewall treated 123-45-6789 as test data, the read guard asked."""
    from gatehouse.tollbooth.dlp import scan

    path = tmp_path / "notes.txt"  # plain text: only the SSN value rule can fire
    path.write_text(f"customer number {ssn}\n" * 3)
    assert evaluate_read(path).restricted_by_values is real
    assert bool([d for d in scan(f"ssn {ssn}") if d.pattern_id == "ssn"]) is real


SCHEMA = ("CREATE TABLE members (id INTEGER PRIMARY KEY, email TEXT NOT NULL, "
          "phone_number TEXT, address TEXT)")


@pytest.mark.regression
@pytest.mark.parametrize(("name", "text"), [
    ("team.js", f"const SCHEMA = `{SCHEMA}`;\n"
                "await db.prepare('INSERT INTO members (email, address) VALUES (?, ?)')"
                ".bind(email, address).run();\n"),
    ("accounts.py", f'SCHEMA = """{SCHEMA}"""\n'
                    'db.execute("INSERT INTO members (email) VALUES (?)", (email,))\n'),
])
def test_sql_in_source_code_is_not_a_database_dump(tmp_path, name, text):
    """Live trial (2026-11-29): an app's team.js — SQL naming an `email` column — was blocked
    as a 'database dump with PII columns'. Column names in code are not anyone's data."""
    path = tmp_path / name
    path.write_text(text)
    verdict = evaluate_read(path)
    assert not verdict.restricted_by_values, verdict.summary


@pytest.mark.regression
@pytest.mark.parametrize("domain", ["acme.example", "example.com", "mail.example.org",
                                    "corp.test", "nowhere.invalid", "box.localhost"])
def test_addresses_at_reserved_domains_are_not_people(tmp_path, domain):
    """Live trial (2026-11-29): a script's usage docstring — `rep@acme.example` five times,
    near 'customer' and 'member' — was flagged as customer email addresses. RFC 2606/6761
    reserve these domains for documentation and testing; no one's address lives there."""
    path = tmp_path / "accounts.py"
    path.write_text('"""Manage customer accounts.\n' + "".join(
        f"    accounts.py add-member Acme rep{i}@{domain}\n" for i in range(5)) + '"""\n')
    assert not evaluate_read(path).restricted_by_values


def test_real_looking_addresses_in_the_same_place_still_count(tmp_path):
    path = tmp_path / "accounts.py"
    path.write_text('"""Manage customer accounts.\n' + "".join(
        f"    accounts.py add-member Acme dana{i}@acmecorp.io\n" for i in range(5)) + '"""\n')
    assert evaluate_read(path).restricted_by_values


def test_a_real_sql_dump_is_still_restricted(tmp_path):
    path = tmp_path / "backup.sql"
    path.write_text(SCHEMA + ";\nINSERT INTO members (email, address) VALUES "
                    "('dana.lee@acmecorp.io', '12 Elm St');\n")
    assert evaluate_read(path).restricted_by_values
