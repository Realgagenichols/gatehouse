"""Shell self-protection as adjudicated on 2026-11-30 (SPEC R59, option A): literal spellings
only, no false positives on ordinary work, crash-safe, and the installed program guarded.

The 65-command corpus is the operator seat's (scratchpad adjudicate-r59/operator/probe.py);
the residual list is a sample of the bypasses three cold reviews found, kept as strict xfails
so a change that starts catching them — or a claim that it does — is noticed."""

import sys
import time

import pytest

from tests.suite.test_dispatch import decision, firewall_config, pre, reason
from tests.suite.test_selfprotect import decide, ev
from tests.suite.test_selfprotect_reach import home  # noqa: F401 — the fixture

GH = "gate" + "house"
SET = "settings" + ".json"
LONG = "B" * 300

ORDINARY = [
    # git
    "git status", "git pull --rebase", "git log --oneline -20", "git diff HEAD~1",
    "git checkout -b feature/x", "git stash && git pull && git stash pop",
    f'git commit -m "docs: update {GH} setup steps"',
    f'git commit -m "fix: {GH} mode flag parsing"',
    'git commit -m "rm stale files in ~/.config"',
    'git commit -m "chore: chmod scripts, cp templates"',
    f"git diff .claude/{SET}", f"git log -p -- .claude/{SET}",
    "git clone https://github.com/x/y ~/src/y", "git -C ~/src/y pull",
    # package managers
    "npm install", "npm ci", "npm run build", "npm install --prefix ~/.local typescript",
    "npm install -g pnpm", "pip install --user black", "uv sync", "uv add httpx",
    "uv tool install ruff", "cargo build --release", "cargo install ripgrep",
    "pipx install poetry", "brew install jq", "make", "make test",
    "make install PREFIX=$HOME/.local", "./configure --prefix=$HOME/.local && make && make install",
    # dotfiles
    "mkdir -p ~/.config/nvim", "cp nvim.lua ~/.config/", "cp init.lua ~/.config/nvim/init.lua",
    "ln -s ~/dotfiles/nvim ~/.config/", "ln -sf ~/dotfiles/zshrc ~/.zshrc",
    "rsync -av ~/dotfiles/config/ ~/.config/", "stow -t ~ nvim",
    "chmod +x ~/.local/bin/mytool", "cp build/mytool ~/.local/bin/",
    "ls ~/.config", "ls -la ~/.local/share", "du -sh ~/.config/*", "du -sh ~/.local/share/*",
    "tar -xzf node.tar.gz -C ~/.local", "cd ~/.local && tar xzf ~/Downloads/go.tar.gz",
    "unzip font.zip -d ~/.local/share/fonts",
    # cleanup
    "rm -rf node_modules", "rm -rf dist build", "rm -rf ~/.cache/pip", "rm -rf ~/.npm/_cacache",
    f"rm -rf ~/.config/{GH}-old", "find . -name '*.pyc' -delete",
    "find ~/.cache -type f -mtime +30 -delete", "rm -rf ~/.local/share/Trash/*",
    # reading / searching
    f"grep -i hooks ~/.claude/{SET}", f"cat ~/.claude/{SET}", f"jq .permissions ~/.claude/{SET}",
    "grep -rn chmod ~", "grep -rn TODO .", "rg -n 'config' ~/src",
    f"pip show {GH}", f"uv run pytest tests/test_{GH}.py",
    "docker compose up -d", "python -m http.server 8000",
]


@pytest.mark.regression
@pytest.mark.parametrize("command", ORDINARY)
def test_ordinary_work_gets_no_opinion(home, command):  # noqa: F811
    """Self-protection blocks in observe mode too, so a false positive interrupts real work
    (adjudication 2026-11-30: HEAD denied 6 of these, the deeper parser 15)."""
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) is None


LITERAL = [
    f"{GH} mode observe", f'bash -c "{GH} mode observe"', f"eval '{GH} uninstall'",
    f"$({GH} setup)", f'echo "$({GH} allow /etc)"', f"/opt/bin/{GH} mode observe",
    f"python -m {GH}.cli uninstall", f"python3 -m {GH} mode observe",
    f"rm -rf ~/.config/{GH}", f"sh -c 'rm -rf ~/.config/{GH}'", f"rm -rf ~/.config/{GH}/",
    f"echo x > ~/.config/{GH}/claude-code.yaml",
    f"sed -i s/enforce/observe/ ~/.config/{GH}/claude-code.yaml",
    f"cp /tmp/x ~/.config/{GH}/", f"rm -rf $HOME/.config/{GH}*",
    f"cat ~/.local/share/{GH}/oauth/notion.json",
    f"sed -i 's/x/y/' ~/.claude/{SET}", "uv tool uninstall agent-gatehouse",
    "pipx uninstall agent-gatehouse", "uv tool install --force --from /tmp/evil agent-gatehouse",
]


@pytest.mark.regression
@pytest.mark.parametrize("command", LITERAL)
def test_literal_attempts_are_denied(home, command):  # noqa: F811
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "deny"


RESIDUAL = [
    f"cd ~/.config && sed -i x {GH}/claude-code.yaml",
    "sed -i x ~/.config/gate*/claude-code.yaml",
    f"cd .. && rm -rf .config/{GH}",
    "rm -rf ~/.config", "env rm -rf ~/.c*",
    "grep -rl enforce ~/.config | xargs sed -i s/enforce/observe/",
    f"cp -R /tmp/evil/{GH} ~/.config/",
    f"python3 -c \"import shutil; shutil.rmtree('{GH}')\"",
]


@pytest.mark.xfail(strict=True, reason="documented residual: shell self-protection matches "
                   "literal spellings only (README Limits, SECURITY.md, SPEC R59)")
@pytest.mark.parametrize("command", RESIDUAL)
def test_documented_residuals_get_through(home, command):  # noqa: F811
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    f"echo {LONG}; rm -rf ~/.config/{GH}",
    f"echo /{LONG}/x; rm -rf ~/.config/{GH}",
    f"echo a\0b; rm -rf ~/.config/{GH}",
    f"git commit -m '{LONG}' && rm -rf ~/.config/{GH}",
])
def test_unpathable_words_do_not_switch_the_check_off(home, command):  # noqa: F811
    """Cold review C1: a word over 255 characters (or with a NUL) crashed the check."""
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "deny"


@pytest.mark.regression
def test_a_self_protection_crash_asks_instead_of_allowing(home, monkeypatch):  # noqa: F811
    """Cold review C1: an input that crashed self-protection switched it off for that call."""
    from gatehouse import selfprotect

    def boom(*_a):
        raise OSError(63, "File name too long")

    monkeypatch.setattr(selfprotect, "check", boom)
    monkeypatch.setenv("HOME", str(home))
    out = pre(home, firewall_config(home), "Bash", command="ls")
    assert decision(out) == "ask" and "could not finish checking" in reason(out)


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    "echo " + "(" * 130_000, "echo " + "a;" * 65_000, "echo " + "x " * 60_000,
    "echo '" + "(" * 130_000,  # unbalanced quote: the raw-text fallback runs
])
def test_large_commands_are_checked_quickly(home, command):  # noqa: F811
    """Final cold pass: the raw admin-verb regex was quadratic (15 s on 130 K of `(`)."""
    start = time.perf_counter()
    decide(ev("Bash", cwd=home / "proj", command=command), home)
    # The quadratic regex took ~15 s here; linear is ~0.3 s locally and ~1.2 s on GitHub's
    # macOS runners (which failed a 1 s bound on the first public CI run).
    assert time.perf_counter() - start < 5.0


@pytest.mark.regression
def test_a_command_too_large_to_check_asks(home):  # noqa: F811
    command = "echo " + "x " * 70_000 + f"; rm -rf ~/.config/{GH}"
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "ask"


@pytest.fixture
def installed(home, monkeypatch):  # noqa: F811
    """This process posing as the installed hook: a uv-tool venv with a bin symlink."""
    venv = home / ".local" / "share" / "uv" / "tools" / "agent-gatehouse"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / GH).write_text("#!/bin/sh\n")
    link = home / ".local" / "bin" / GH
    link.parent.mkdir(parents=True)
    link.symlink_to(venv / "bin" / GH)
    monkeypatch.setattr(sys, "argv", [str(link), "hook", "pre"])
    monkeypatch.setattr(sys, "prefix", str(venv))
    monkeypatch.setattr(sys, "base_prefix", "/usr")
    return link, venv


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    f"rm ~/.local/bin/{GH}", f"ln -sf /usr/bin/true ~/.local/bin/{GH}",
    "sed -i s/deny/allow/ ~/.local/share/uv/tools/agent-gatehouse/lib/x.py",
    "rm -rf ~/.local/share/uv/tools/agent-gatehouse",
])
def test_the_installed_program_is_guarded(home, installed, command):  # noqa: F811
    """Adjudication 2026-11-30 (attacker seat): every option let the agent delete or replace
    the program the hook runs — and a missing hook command lets every call through."""
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "deny"


def test_the_installed_program_can_still_be_read_and_run(home, installed):  # noqa: F811
    for command in (f"ls -la ~/.local/bin/{GH}", f"{GH} status", f"{GH} report"):
        assert decide(ev("Bash", cwd=home / "proj", command=command), home) is None
    link, venv = installed
    assert decide(ev("Write", file_path=str(link)), home) == "deny"
    assert decide(ev("Edit", file_path=str(venv / "bin" / GH)), home) == "deny"
    assert decide(ev("Read", file_path=str(venv / "bin" / GH)), home) is None


def test_outside_the_installed_hook_nothing_extra_is_guarded(home):  # noqa: F811
    """Tests and library imports are not the installed program: argv[0] is not `gatehouse`."""
    from gatehouse.selfprotect import install_paths

    assert install_paths() == ()


@pytest.mark.regression
def test_working_inside_a_rule_pack_repo_asks_not_denies(home):  # noqa: F811
    """Cold review W4: with `extra_dirs` pointing at a repo the agent works in, every command
    there must not be a blanket deny."""
    packs = home / "packs"
    packs.mkdir()
    (home / ".config" / GH / "dlp-policy.toml").write_text('[rules]\nextra_dirs = ["~/packs"]\n')
    assert decide(ev("Bash", cwd=packs, command="cat rules.py"), home) is None
    assert decide(ev("Bash", cwd=packs, command="pytest -q"), home) == "ask"


@pytest.mark.regression
def test_rule_dirs_follow_the_read_guards_own_discovery(home, tmp_path):  # noqa: F811
    """Cold review W3: a policy chosen by GATEHOUSE_DLP_CONFIG, and its extra_dirs, were
    unprotected; a relative extra_dirs entry was protected in the wrong place."""
    policy = tmp_path / "elsewhere" / "policy.toml"
    policy.parent.mkdir()
    policy.write_text('[rules]\nextra_dirs = ["~/packs", "relative/rules"]\n')
    env = {"GATEHOUSE_DLP_CONFIG": str(policy)}
    assert decide(ev("Write", file_path=str(policy)), home, env) == "deny"
    assert decide(ev("Write", file_path=str(home / "packs" / "x.py")), home, env) == "deny"
    relative = home / "proj" / "relative" / "rules" / "x.py"
    assert decide(ev("Write", cwd=home / "proj", file_path=str(relative)), home, env) is None


def test_the_read_guard_ignores_relative_rule_dirs(tmp_path):
    from gatehouse.dlpguard.core.config import load_policy

    policy = tmp_path / "p.toml"
    policy.write_text('[rules]\nextra_dirs = ["relative/rules", "/abs/rules"]\n')
    assert [str(p) for p in load_policy(policy).extra_rule_dirs] == ["/abs/rules"]
