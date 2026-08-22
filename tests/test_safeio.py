import pytest

from apollo.core.safeio import PathEscapeError, SafeWriter, safe_filename


def test_normal_write(tmp_path):
    w = SafeWriter(tmp_path / "out")
    p = w.write_text("databases/users.txt", "hello")
    assert p.exists() and p.read_text(encoding="utf-8") == "hello"


@pytest.mark.parametrize("evil", ["../escape.txt", "../../etc/passwd", "/abs/path.txt", "a/../../b"])
def test_traversal_blocked(tmp_path, evil):
    w = SafeWriter(tmp_path / "out")
    with pytest.raises(PathEscapeError):
        w.write_text(evil, "x")


def test_symlink_escape_blocked(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "root"
    root.mkdir()
    link = root / "link"
    link.symlink_to(outside, target_is_directory=True)
    w = SafeWriter(root)
    with pytest.raises(PathEscapeError):
        w.write_text("link/file.txt", "nope")


def test_safe_filename_neutralizes_evil_names():
    assert ".." not in safe_filename("../../db; rm -rf")
    assert "/" not in safe_filename("../users/passwords")
    assert safe_filename("") == "file"
