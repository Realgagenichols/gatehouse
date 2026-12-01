"""R21 — placeholders, loopback URLs, look-alike names and ordinary code are not Restricted.

Every negative here has a positive twin in the same class: a control proves
nothing unless the smallest real secret next to it still fires.
"""
from __future__ import annotations

import pytest

from gatehouse.dlpguard.core.models import Tier
from tests.dlpguard.conftest import restricted_rules

PLACEHOLDERS = [
    "password=password\n",
    "db_password=db_password\n",
    "SERVICE_ACCOUNT_API_TOKEN=service_account_api_token\n",
    "PASSWORD=changeme\n",
    "password: CHANGE_ME_PLEASE\n",
    "password = xxxxxxxx\n",
    "password=<your-password>\n",
    "db_password=${DB_PASSWORD}\n",
    "password={{ vault_password }}\n",
    "password=********\n",
    "api_key=<your-key>\n",
    "api_key=xxxxxxxxxxxxxxxxxxxxxxxx\n",
    "API_KEY=your_api_key_goes_here_ok\n",
    "token=XXXXXXXXXXXXXXXXXXXXXXXXXXXX\n",
    "secret=changeme-changeme-changeme\n",
    '{"password": "changeme"}\n',
    '{"api_key": "<your-key>"}\n',
]

LOOPBACK = [
    "REDIS_URL=redis://localhost:6379/0\n",
    "DATABASE_URL=postgres://user:pass@127.0.0.1:5432/app\n",
    "DATABASE_URL=postgresql://user:pass@localhost/app\n",
    "AMQP=amqp://guest:guest@[::1]:5672/\n",
    "MONGO=mongodb://root:example@0.0.0.0:27017\n",
    "Host required (e.g., `rediss://:pass@localhost`)\n",   # markdown backticks
    'url = "postgres://app:s3cr3tpw@127.0.0.1"\n',
    # No credentials at all: an address, not a secret.
    "REDIS_URL=redis://cache.internal:6379/0\n",
]

ORDINARY_CODE = '''\
"""Credential helpers."""
import os


class Client:
    def __init__(self, username, password, token=None):
        self.username = username
        self.password = password
        self.token = token

    def login(self):
        return connect(user=self.username, password=self.password,
                       token=self.token_provider.current_access_token_value)


def from_env():
    password = os.environ["SERVICE_PASSWORD"]
    api_key = os.environ.get("SERVICE_API_KEY_NAME_THAT_IS_LONG")
    secret = settings.DEFAULT_SECRET_PROVIDER_CLASS_NAME
    return Client("svc", password=password, token=api_key or secret)
'''


class TestPlaceholders:
    @pytest.mark.regression
    @pytest.mark.parametrize("content", PLACEHOLDERS)
    def test_placeholder_is_not_restricted(self, engine, tmp_file, content):
        result = engine.classify_file(tmp_file(content, suffix=".cfg"))
        assert restricted_rules(result) == set()

    @pytest.mark.parametrize(("content", "rule"), [
        ("password=hunter2hunter2\n", "PASSWORD_ASSIGNMENT"),
        ("password=passw0rd-2024\n", "PASSWORD_ASSIGNMENT"),
        ("api_key=a1b2c3d4e5f6a7b8c9d0e1f2\n", "API_KEY_ASSIGNMENT"),
        ("token=9f8e7d6c5b4a39281706f5e4d3c2\n", "GENERIC_SECRET"),
    ])
    def test_real_value_next_to_it_still_is(self, engine, tmp_file, content, rule):
        result = engine.classify_file(tmp_file(content, suffix=".cfg"))
        assert rule in restricted_rules(result)

    @pytest.mark.regression
    def test_yaml_secret_keys_use_the_same_placeholder_list(self, engine, tmp_file):
        path = tmp_file(
            "db:\n  db_password: db_password\n  api_key: changeme\n  secret: <secret>\n",
            suffix=".yaml",
        )
        assert restricted_rules(engine.classify_file(path)) == set()


class TestLoopbackConnectionStrings:
    @pytest.mark.regression
    @pytest.mark.parametrize("content", LOOPBACK)
    def test_loopback_or_credential_free_url_is_not_restricted(self, engine, tmp_file, content):
        result = engine.classify_file(tmp_file(content, suffix=".cfg"))
        assert restricted_rules(result) == set()

    @pytest.mark.parametrize("content", [
        "DATABASE_URL=postgres://user:pass@db.prod.internal:5432/app\n",
        "REDIS_URL=redis://:s3cr3tpw@10.0.0.12:6379/0\n",
        "MONGO=mongodb+srv://app:s3cr3tpw@cluster0.abcd.mongodb.net/prod\n",
        # A hostname that merely starts like a loopback address.
        "DATABASE_URL=postgres://user:pass@localhost.evil.example.net/app\n",
        "DATABASE_URL=postgres://user:pass@127.example.net/app\n",
    ])
    def test_remote_url_with_credentials_still_is(self, engine, tmp_file, content):
        result = engine.classify_file(tmp_file(content, suffix=".cfg"))
        assert "CONNECTION_STRING" in restricted_rules(result)


class TestLookAlikeNames:
    @pytest.mark.regression
    @pytest.mark.parametrize("name", [
        "environment.py",
        "dotenv_loader.py",
        "my.environment",
        "credentials.py",
        "credentials_test.go",
        "keyboard.keymap",
        "monkey.txt",
        "agenda.txt",
        ".env/readme.txt",          # a directory called .env
        "credentials/notes.txt",    # a directory called credentials
        "certs.pem.d/readme.txt",
        ".env.example",
        ".env.sample",
        "id_rsa.pub",
    ])
    def test_name_is_not_restricted(self, engine, named_file, name):
        result = engine.classify_file(named_file(name))
        assert restricted_rules(result) == set()

    @pytest.mark.parametrize(("name", "rule"), [
        (".env", "META_ENV_FILE"),
        (".env.local", "META_ENV_FILE"),
        (".env.production", "META_ENV_FILE"),
        ("prod.env", "META_ENV_FILE"),
        ("credentials", "META_ENV_FILE"),
        ("credentials.json", "META_ENV_FILE"),
        ("aws_credentials.csv", "META_ENV_FILE"),
        ("secrets.yml", "META_ENV_FILE"),
        (".netrc", "META_ENV_FILE"),
        ("id_rsa", "META_PRIVATE_KEY_FILE"),
        ("server.key", "META_PRIVATE_KEY_FILE"),
        ("tls.PEM", "META_PRIVATE_KEY_FILE"),
        ("prod_db_dump.gz", "META_DB_DUMP"),
    ])
    def test_real_secret_file_name_still_is(self, engine, named_file, name, rule):
        result = engine.classify_file(named_file(name))
        assert rule in restricted_rules(result)

    def test_non_restricted_filename_rules_are_word_matched_too(self, engine, named_file):
        hit = engine.classify_file(named_file("acme_nda_signed.txt"))
        miss = engine.classify_file(named_file("calendar_agenda.txt"))
        assert "META_LEGAL_FILE" in {f.rule_name for f in hit.findings}
        assert "META_LEGAL_FILE" not in {f.rule_name for f in miss.findings}


class TestOrdinaryCode:
    @pytest.mark.regression
    @pytest.mark.parametrize("name", ["credentials.py", "client.py", "auth.ts"])
    def test_code_passing_credentials_around_is_not_restricted(self, engine, named_file, name):
        result = engine.classify_file(named_file(name, ORDINARY_CODE))
        assert restricted_rules(result) == set()
        assert result.classification != Tier.RESTRICTED

    @pytest.mark.parametrize(("line", "rule"), [
        ('password = "hunter2hunter2"\n', "PASSWORD_ASSIGNMENT"),
        ("API_KEY = 'a1b2c3d4e5f6a7b8c9d0e1f2'\n", "API_KEY_ASSIGNMENT"),
        ('conn = connect(token="9f8e7d6c5b4a39281706f5e4d3c2")\n', "GENERIC_SECRET"),
    ])
    def test_hardcoded_literal_in_code_still_is(self, engine, named_file, line, rule):
        result = engine.classify_file(named_file("credentials.py", ORDINARY_CODE + line))
        assert rule in restricted_rules(result)

    @pytest.mark.regression
    @pytest.mark.parametrize("line", [
        'ERRORS = {FPDF_ERR_PASSWORD: "Incorrect password error"}\n',   # prose, not a literal
        "add_argument('--token', help='token: abcdefghijklmnopqrstuvwxyz of the hub')\n",
    ])
    def test_quoted_prose_in_code_is_not_a_literal(self, engine, named_file, line):
        result = engine.classify_file(named_file("consts.py", line))
        assert restricted_rules(result) == set()

    def test_unquoted_value_in_a_shell_script_is_a_literal(self, engine, named_file):
        result = engine.classify_file(named_file("deploy.sh", "export PASSWORD=hunter2hunter2\n"))
        assert "PASSWORD_ASSIGNMENT" in restricted_rules(result)


class TestKeywordsMatchWholeTerms:
    @pytest.mark.regression
    @pytest.mark.parametrize("content", [
        "classname businessname lessness " * 5,       # "ssn" inside other words
        "<span class='a'> span more span stuff span " * 3,   # "pan " inside "span "
        "cvcurve gplv3compatible " * 5,
        "touch-action: pan-x pan-y; pan-left pan-right " * 3,    # keyword is "pan " (with space)
    ])
    def test_substring_of_another_word_does_not_count(self, engine, tmp_file, content):
        result = engine.classify_file(tmp_file(content))
        assert restricted_rules(result) == set()

    def test_keyword_with_trailing_space_needs_the_space(self, engine, tmp_file):
        result = engine.classify_file(tmp_file("the PAN is masked; PAN\tfield; pan stored\n"))
        assert "KW_PAYMENT_CARD" in restricted_rules(result)

    def test_whole_terms_and_plurals_still_count(self, engine, tmp_file):
        content = "customer_ssn column; SSNs are masked; the SSN: field\n"
        result = engine.classify_file(tmp_file(content))
        kw = next(f for f in result.findings if f.rule_name == "KW_PII_IDENTIFIERS")
        assert kw.count == 3

    @pytest.mark.regression
    def test_context_keyword_must_be_a_whole_term(self, engine, tmp_file):
        """"tin" inside "setting" is not tax-id context for nine-digit numbers."""
        numbers = "values 123456789 234567891 345678912\n"
        miss = engine.classify_file(tmp_file("setting listing\n" + numbers))
        hit = engine.classify_file(tmp_file("TIN list\n" + numbers))
        assert "SSN_NODASH" not in restricted_rules(miss)
        assert "SSN_NODASH" in restricted_rules(hit)

    @pytest.mark.regression
    def test_json_key_must_be_a_whole_term(self, engine, tmp_file):
        miss = engine.classify_file(tmp_file('{"businessName": "Acme"}', suffix=".json"))
        hit = engine.classify_file(tmp_file('{"customerSsn": "x"}', suffix=".json"))
        assert "STRUCT_JSON_PII_KEYS" not in restricted_rules(miss)
        assert "STRUCT_JSON_PII_KEYS" in restricted_rules(hit)

    @pytest.mark.regression
    def test_csv_header_must_be_a_whole_term(self, engine, tmp_file):
        miss = engine.classify_file(tmp_file("adobe_id,price\n1,2\n", suffix=".csv"))
        hit = engine.classify_file(tmp_file("id,dob\n1,2\n", suffix=".csv"))
        assert "STRUCT_CSV_PII_HEADERS" not in restricted_rules(miss)
        assert "STRUCT_CSV_PII_HEADERS" in restricted_rules(hit)


@pytest.mark.regression
def test_a_doc_table_naming_the_patterns_does_not_ask(tmp_path):
    """gatehouse's own docs/components/tollbooth.md (2026-11-30): a markdown table listing
    `password:`/`pwd=` and `postgres://user:pass@...` was read as a password and a
    connection string."""
    from gatehouse.dlpguard import evaluate_read

    doc = tmp_path / "patterns.md"
    doc.write_text(
        "| `connection-string` | DB URLs with credentials (`postgres://user:pass@...`) |\n"
        "| `password-assignment` | `password:`/`passwd:`/`pwd=` assignments |\n")
    assert not evaluate_read(doc).restricted_by_values
    real = tmp_path / "real.md"
    real.write_text("db: postgres://app:Xq9!vR2mzL@db.prod.acme.io:5432/app\n"
                    "password: Xq9!vR2mzLp\n")
    assert evaluate_read(real).restricted_by_values
