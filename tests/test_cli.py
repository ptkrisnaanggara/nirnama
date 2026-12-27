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
