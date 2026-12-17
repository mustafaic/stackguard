import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from tools import export_daily_digest


ROOT = Path(__file__).resolve().parents[2]
XLSX = "stackguard-guvenlik-ozeti-2099-01-04.xlsx"
NAMES = ("gunluk-ozet.eml", "gunluk-ozet.html", XLSX)
DRIVER = """
import importlib.metadata
import json
import os
from pathlib import Path
import runpy
import sys

args = sys.argv[1:]
assert args[:2] == ['compose', '-f'], args
root = Path(os.environ['SG_TEST_CHECKOUT'])
assert Path(args[2]) == root / 'deploy' / 'docker-compose.yml', args
args = args[3:]
assert os.environ['COMPOSE_PROJECT_NAME'] == 'sgornek-c'
with open(os.environ['SG_TEST_LOG'], 'a', encoding='utf-8') as log:
    print(json.dumps(args), file=log)
mode = os.environ['SG_TEST_MODE']
remote = '/tmp/stackguard-mail.MockDirectory'
if args == ['exec', '-T', 'orchestrator', 'python', 'tools/export_daily_digest.py', '--code-hash']:
    if mode == 'old':
        print('unrecognized arguments: --code-hash', file=sys.stderr)
        sys.exit(2)
    exporter = Path(os.environ['SG_TEST_CONTAINER']) / 'tools' / 'export_daily_digest.py'
    def installed(name):
        if name == 'openpyxl':
            return '0.0.1' if mode == 'renderer-change' else '3.1.5'
        if name == 'et-xmlfile':
            return '2.0.0'
        raise importlib.metadata.PackageNotFoundError(name)
    importlib.metadata.version = installed
    sys.argv = [str(exporter), '--code-hash']
    runpy.run_path(str(exporter), run_name='__main__')
if args == ['exec', '-T', 'orchestrator', 'mktemp', '-d', '/tmp/stackguard-mail.XXXXXXXXXX']:
    print(remote)
elif args == ['exec', '-T', 'orchestrator', 'python', 'tools/export_daily_digest.py', '--out', remote, '--artifact-names']:
    if mode == 'export-error':
        sys.exit(2)
    print('gunluk-ozet.eml')
    print('gunluk-ozet.html')
    if mode != 'text':
        print('%s')
elif args[:2] == ['cp', f'orchestrator:{remote}/.'] and len(args) == 3:
    dest = Path(args[2])
    assert dest.is_dir() and dest.name == '.stackguard-mail-work', args
    for name in ('gunluk-ozet.eml', 'gunluk-ozet.html') + (() if mode in ('partial', 'text') else ('%s',)):
        (dest / name).write_text('generated ' + name, encoding='utf-8')
    if mode == 'copy-error':
        sys.exit(2)
else:
    assert args == ['exec', '-T', 'orchestrator', 'rm', '-r', remote], args
""" % (XLSX, XLSX)


def _bash():
    if os.name == "nt":
        git_bash = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe"
        if git_bash.is_file():
            return str(git_bash)
    return shutil.which("bash")


@pytest.fixture
def fake_docker(tmp_path):
    checkout, container = tmp_path / "çalışma kopyası", tmp_path / "konteyner kodu"
    for root, newline in ((checkout, b"\r\n"), (container, b"\n")):
        for name in ("core", "orchestrator", "tools"):
            (root / name).mkdir(parents=True)
        (root / "core/auth.py").write_bytes(b"# unrelated")
        (root / "orchestrator/main.py").write_bytes(b"# orchestrator" + newline)
        (root / "requirements.txt").write_bytes(b"openpyxl==3.1.5" + newline + b"fastapi==1.2.3" + newline)
        for name in export_daily_digest._fingerprint_entries("source"):
            data = (ROOT / name).read_bytes() if name.startswith("tools/") else '"Türkçe"\n# no final newline'.encode()
            (root / name).write_bytes(data.replace(b"\r\n", b"\n").replace(b"\n", newline))
    for name in ("ozet_mail_al.sh", "ozet_mail_al.ps1"):
        shutil.copyfile(ROOT / "tools" / name, checkout / "tools" / name)

    binary_dir = tmp_path / "komut araçları"
    binary_dir.mkdir()
    driver = binary_dir / "fake_docker.py"
    driver.write_text(DRIVER, encoding="utf-8")
    docker_shell = binary_dir / "docker"
    docker_shell.write_bytes(b'#!/bin/sh\nexec "$SG_TEST_PYTHON" "$SG_TEST_DRIVER" "$@"\n')
    docker_shell.chmod(0o755)
    (binary_dir / "docker.cmd").write_text(
        '@echo off\n"%SG_TEST_PYTHON%" "%SG_TEST_DRIVER%" %*\n', encoding="ascii"
    )
    log = tmp_path / "docker.jsonl"
    out = tmp_path / "çıktı klasörü [örnek]"
    out.mkdir()

    def run(shell, mode="ok"):
        env = {
            **os.environ,
            "COMPOSE_PROJECT_NAME": "sgornek-c",
            "SG_TEST_CHECKOUT": str(checkout),
            "SG_TEST_CONTAINER": str(container),
            "SG_TEST_PYTHON": Path(sys.executable).as_posix(),
            "SG_TEST_DRIVER": driver.as_posix(),
            "SG_TEST_LOG": str(log),
            "SG_TEST_MODE": mode,
            "PATH": str(binary_dir) + os.pathsep + os.environ["PATH"],
        }
        if shell == "ps1":
            powershell = shutil.which("powershell.exe") if os.name == "nt" else shutil.which("pwsh")
            if not powershell:
                pytest.skip("PowerShell unavailable")
            cmd = [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                   str(checkout / "tools/ozet_mail_al.ps1"), "-Out", str(out)]
        else:
            if not _bash():
                pytest.skip("Bash unavailable")
            cmd = [_bash(), str(checkout / "tools/ozet_mail_al.sh"), str(out)]
        result = subprocess.run(cmd, cwd=tmp_path, env=env, capture_output=True, timeout=30)
        messages = (result.stdout + result.stderr).decode("utf-8", errors="replace")
        calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
        return result.returncode, messages, calls

    return run, out, container


@pytest.mark.parametrize("shell", ["sh", "ps1"])
def test_wrappers_accept_crlf_then_remove_owned_files_before_a_code_mismatch(fake_docker, shell):
    run, out, container = fake_docker
    (out / "başka dosya.txt").write_text("keep", encoding="utf-8")
    code, messages, calls = run(shell)
    assert code == 0, messages
    assert all((out / name).is_file() for name in NAMES)
    assert all(str(out / name) in messages for name in NAMES)
    assert all(call[0] != "cp" or call[1].startswith("orchestrator:/tmp/") for call in calls)
    assert not (out / ".stackguard-mail-work").exists()

    (container / "core/email_html.py").write_text("# different mail renderer", encoding="utf-8")
    code, messages, after = run(shell)
    assert code != 0
    assert "core/email_html.py" in messages
    assert "mail kodu bu" in messages
    assert after[len(calls):] == [["exec", "-T", "orchestrator", "python", "tools/export_daily_digest.py", "--code-hash"]]
    assert set(path.name for path in out.iterdir()) == {"başka dosya.txt"}


@pytest.mark.parametrize("shell", ["sh", "ps1"])
def test_wrappers_ignore_unrelated_code_and_publish_text_only_after_an_xlsx_run(fake_docker, shell):
    run, out, container = fake_docker
    (container / "core/auth.py").write_text("# different unrelated module", encoding="utf-8")
    (container / "requirements.txt").write_text("openpyxl==3.1.5\nfastapi==9.9.9\n", encoding="utf-8")
    (out.parent / "çalışma kopyası" / "requirements.txt").write_bytes(
        b"openpyxl == 3.1.5  # Excel renderer\r\nfastapi==1.2.3\r\n"
    )
    code, messages, _ = run(shell)
    assert code == 0, messages
    assert (out / XLSX).is_file()
    code, messages, _ = run(shell, "text")
    assert code == 0, messages
    assert not (out / XLSX).exists()
    assert all((out / name).is_file() for name in NAMES[:2])


@pytest.mark.parametrize("shell", ["sh", "ps1"])
def test_wrappers_reject_a_different_installed_renderer_before_export(fake_docker, shell):
    run, out, _ = fake_docker
    code, messages, calls = run(shell, "renderer-change")
    assert code != 0
    assert "renderer/openpyxl" in messages
    assert len(calls) == 1
    assert not list(out.iterdir())


@pytest.mark.parametrize(("first", "second"), [("ps1", "sh"), ("sh", "ps1")])
def test_wrappers_share_output_ownership(fake_docker, first, second):
    run, out, _ = fake_docker
    out.rmdir()
    code, messages, _ = run(first)
    assert code == 0, messages
    assert all((out / name).is_file() for name in NAMES)
    code, messages, _ = run(second, "old")
    assert code != 0
    assert "mail kodu" in messages
    assert not list(out.iterdir())


@pytest.mark.parametrize("shell", ["sh", "ps1"])
def test_wrappers_preserve_unowned_files_and_directories(fake_docker, shell):
    run, out, _ = fake_docker
    manual = out / "stackguard-guvenlik-ozeti-2098-12-31.xlsx"
    folder = out / "gunluk-ozet.eml"
    folder.mkdir()
    (folder / "belge.txt").write_text("keep", encoding="utf-8")
    manual.write_text("manual", encoding="utf-8")
    code, messages, calls = run(shell)
    assert code != 0
    assert "gunluk-ozet.eml" in messages
    assert not calls
    assert manual.read_text(encoding="utf-8") == "manual"
    assert (folder / "belge.txt").is_file()
    assert not (out / ".stackguard-mail-work").exists()


@pytest.mark.parametrize("shell", ["sh", "ps1"])
def test_wrappers_preserve_replaced_files_during_cleanup(fake_docker, shell):
    run, out, _ = fake_docker
    code, messages, calls = run(shell)
    assert code == 0, messages
    replaced = out / XLSX
    replaced.write_text("replaced by a user", encoding="utf-8")
    code, messages, after = run(shell)
    assert code != 0
    assert XLSX in messages
    assert after == calls
    assert set(out.iterdir()) == {replaced}
    assert replaced.read_text(encoding="utf-8") == "replaced by a user"


@pytest.mark.parametrize("shell", ["sh", "ps1"])
@pytest.mark.parametrize("mode", ["old", "partial", "export-error", "copy-error"])
def test_wrappers_stop_without_publishing_on_failure(fake_docker, shell, mode):
    run, out, _ = fake_docker
    code, messages, calls = run(shell, mode)
    assert code != 0
    assert not list(out.iterdir())
    if mode == "old":
        assert "mail kodu" in messages
        assert len(calls) == 1
    else:
        assert calls[-1] == ["exec", "-T", "orchestrator", "rm", "-r", "/tmp/stackguard-mail.MockDirectory"]


def test_code_hash_normalizes_crlf_only(tmp_path, monkeypatch):
    monkeypatch.setattr(export_daily_digest, "ROOT", tmp_path)
    filenames = export_daily_digest._fingerprint_entries("source")
    for relative in filenames:
        path = tmp_path / relative
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"one\rtwo\r\nthree")
    expected = hashlib.sha256(b"one\rtwo\nthree").hexdigest()
    assert set(export_daily_digest.code_hashes()) >= {f"{expected}  {name}" for name in filenames}


def test_code_hash_tracks_rendering_dependencies_and_ignores_unrelated_code(tmp_path, monkeypatch):
    monkeypatch.setattr(export_daily_digest, "ROOT", tmp_path)
    for relative in [*export_daily_digest._fingerprint_entries("source"), "core/auth.py", "orchestrator/main.py"]:
        path = tmp_path / relative
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"# original")
    (tmp_path / "requirements.txt").write_text("openpyxl==3.1.5\nfastapi==1.2.3\n", encoding="utf-8")
    hashes = export_daily_digest.code_hashes()
    (tmp_path / "core/auth.py").write_bytes(b"# unrelated change")
    (tmp_path / "orchestrator/main.py").write_bytes(b"# unrelated scheduler housekeeping")
    assert export_daily_digest.code_hashes() == hashes
    assert any(line.endswith("  core/email_html.py") for line in hashes)
    installed = export_daily_digest.version
    monkeypatch.setattr(export_daily_digest, "version", lambda name: "0.0.1" if name == "openpyxl" else installed(name))
    assert set(export_daily_digest.code_hashes()) - set(hashes) == {
        f"{hashlib.sha256(b'0.0.1').hexdigest()}  renderer/openpyxl"
    }
