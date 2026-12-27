import json
import os
import subprocess
import sys
from pathlib import Path


def run(*args: str, stdin: bytes = b"", **env: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "nirnama", *args],
        input=stdin,
        capture_output=True,
        env={**os.environ, **env},
        timeout=30,
    )


def test_scan_hides_values_by_default(tmp_path: Path) -> None:
    file = tmp_path / "a.log"
    file.write_text("ok\nNIK 3171011708450001\n")
    result = run("scan", str(tmp_path))
    assert result.returncode == 1
    assert b"a.log:2:5: NIK ************0001" in result.stdout
    assert b"3171011708450001" not in result.stdout + result.stderr
    assert b"3171011708450001" in run("scan", "--show-values", str(file)).stdout


def test_scan_json_and_clean_exit() -> None:
    result = run("scan", "--format", "json", stdin=b"HP 081234567890")
    record = json.loads(result.stdout)
    assert (record["entity"], record["line"], record["column"]) == ("PHONE", 1, 4)
    assert run("scan", stdin=b"bersih").returncode == 0


def test_scan_reports_missing_and_binary_files(tmp_path: Path) -> None:
    assert run("scan", str(tmp_path / "hilang")).returncode == 2
    (tmp_path / "x.bin").write_bytes(b"\0NIK 3171011708450001")
    result = run("scan", str(tmp_path))
    assert result.returncode == 0 and b"skipped binary" in result.stderr


def test_mask_preserves_other_bytes() -> None:
    source = b"\xff\xfe caf\xc3\xa9\r\nNIK 3171011708450001\r\nakhir"
    expected = b"\xff\xfe caf\xc3\xa9\r\nNIK [NIK]\r\nakhir"
    assert run("mask", stdin=source).stdout == expected


def test_label_on_the_previous_line_counts() -> None:
    assert run("mask", stdin=b"NPWP:\n013121660091000\n").stdout == b"NPWP:\n[NPWP]\n"
    assert run("mask", stdin=b"resi:\n3171011708450001\n").stdout == b"resi:\n3171011708450001\n"


def test_hash_key_comes_from_the_environment() -> None:
    assert run("mask", "--style", "hash", NIRNAMA_KEY="").returncode == 2
    result = run("mask", "--style", "hash", stdin=b"HP 081234567890", NIRNAMA_KEY="k" * 32)
    assert result.returncode == 0 and result.stdout.startswith(b"HP [PHONE:")


def test_entity_and_min_score_options() -> None:
    text = b"NIK 3171011708450001 HP 081234567890 dari 203.0.113.7\n"
    only = run("mask", "--entity", "PHONE", "--entity", "IP", stdin=text)
    assert only.stdout == b"NIK 3171011708450001 HP [PHONE] dari [IP]\n"
    weak = b"kode 3199011708450001"
    assert run("scan", stdin=weak).returncode == 0
    assert run("scan", "--min-score", "0.3", stdin=weak).returncode == 1
    assert run("scan", "--min-score", "2", stdin=weak).returncode == 2
    assert run("scan", "--entity", "KTP", stdin=weak).returncode == 2


def test_mask_reads_a_file_without_changing_it(tmp_path: Path) -> None:
    file = tmp_path / "a.log"
    file.write_bytes(b"HP 0812-3456-7890\n")
    assert run("mask", "--style", "partial", str(file)).stdout == b"HP ****-****-7890\n"
    assert file.read_bytes() == b"HP 0812-3456-7890\n"
    assert run("mask", str(tmp_path / "hilang")).returncode == 2


def test_scan_skips_hidden_and_dependency_folders(tmp_path: Path) -> None:
    for name in (".git", "node_modules", "logs"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "a.log").write_text("NIK 3171011708450001\n")
    lines = run("scan", str(tmp_path)).stdout.splitlines()
    assert len(lines) == 1 and b"logs" in lines[0]
