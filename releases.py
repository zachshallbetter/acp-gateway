"""Check a published release package before ACP deploys it (#258).

A release is two files on one GitHub release: `manifest.json` and one `.tar.gz`. The manifest names the version, the
commit and the sha256 of every other file in the archive. `open_package` returns the files to send to Vercel only
when all of it agrees; it reads nothing from the network and writes nothing to disk.

It proves the files are the ones the release names. It does not prove that they were built from the commit: anyone
who can publish a release on the repository can name any files.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import zlib

MANIFEST = "manifest.json"
OUTPUT = "output/"                              # a Vercel build output (Build Output API v3)
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_UNPACKED_BYTES = 192 * 1024 * 1024
MAX_FILES = 5000
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")


class PackageError(ValueError):
    """The package is not the release it says it is. The text is safe to return to the caller."""


def _unique(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise PackageError("the manifest names a key twice")
    return out


def _path(name):
    """A relative path with one spelling, or PackageError."""
    clean = name[2:] if name.startswith("./") else name
    parts = clean.split("/")
    if not clean or len(clean) > 512 or "\\" in clean or any(ord(c) < 32 or ord(c) == 127 for c in clean) or \
            any(part in ("", ".", "..") for part in parts):
        raise PackageError(f"the path {name[:80]!r} is not a plain relative path")
    return clean


def read_manifest(raw, tag, sha, manifest_sha256):
    """{path: sha256 hex} from the manifest, once it is the one the caller named, for this tag and commit."""
    if hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise PackageError("the release's manifest is not the one named in manifest_sha256")
    try:
        manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError):
        raise PackageError("the manifest is not JSON") from None
    if not isinstance(manifest, dict) or type(manifest.get("format")) is not int or manifest["format"] != 1:
        raise PackageError("the manifest is not format 1")
    if manifest.get("commit") != sha:
        raise PackageError("the manifest names another commit")
    if not isinstance(manifest.get("version"), str) or tag not in (manifest["version"], "v" + manifest["version"]):
        raise PackageError("the manifest names another version than the tag")
    files = manifest.get("files")
    if not isinstance(files, dict) or not files or len(files) > MAX_FILES:
        raise PackageError(f"the manifest must name 1 to {MAX_FILES} files")
    out = {}
    for name, digest in files.items():
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise PackageError(f"the manifest has no sha256 for {name[:80]!r}")
        path = _path(name)
        if path in out or path == MANIFEST:
            raise PackageError(f"the manifest names {path[:80]!r} twice or names itself")
        out[path] = digest[len("sha256:"):]
    return out


def _unpack(archive):
    """The archive's bytes decompressed, never past the cap."""
    stream = zlib.decompressobj(wbits=31)
    try:
        raw = stream.decompress(archive, MAX_UNPACKED_BYTES + 1)
    except zlib.error:
        raise PackageError("the archive is not gzip") from None
    if len(raw) > MAX_UNPACKED_BYTES:
        raise PackageError(f"the archive unpacks to more than {MAX_UNPACKED_BYTES // 1024 // 1024} MiB")
    if not stream.eof or stream.unused_data:
        raise PackageError("the archive is cut short or has data after its end")
    return raw


def open_package(archive, manifest_raw, tag, sha, manifest_sha256):
    """The Vercel build output in a release, as [{"path", "data", "executable"}], paths under `output/`.

    Every file must be in the manifest with that hash, and every file in the manifest must be there. Links, devices
    and sparse files are refused."""
    expected = read_manifest(manifest_raw, tag, sha, manifest_sha256)
    seen, files, manifest_seen = set(), [], False
    try:
        with tarfile.open(fileobj=io.BytesIO(_unpack(archive)), mode="r:") as tar:
            for member in tar:
                if member.isdir():
                    continue
                if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.issparse():
                    raise PackageError(f"{member.name[:80]!r} is not a regular file")
                path = _path(member.name)
                data = tar.extractfile(member).read()
                if path == MANIFEST:
                    if manifest_seen or data != manifest_raw:
                        raise PackageError("the archive's own manifest is not the release's manifest")
                    manifest_seen = True
                    continue
                if path in seen:
                    raise PackageError(f"the archive holds {path[:80]!r} twice")
                if path not in expected:
                    raise PackageError(f"the archive holds {path[:80]!r}, which the manifest does not name")
                if hashlib.sha256(data).hexdigest() != expected[path]:
                    raise PackageError(f"{path[:80]!r} does not match its hash in the manifest")
                seen.add(path)
                if path.startswith(OUTPUT):
                    files.append({"path": path, "data": data, "executable": bool(member.mode & 0o100)})
    except (tarfile.TarError, EOFError, OSError, OverflowError):
        raise PackageError("the archive is not a readable tar file") from None
    missing = sorted(set(expected) - seen)
    if missing:
        raise PackageError(f"the archive is missing {missing[0][:80]!r}"
                           + (f" and {len(missing) - 1} more" if len(missing) > 1 else ""))
    _check_output(files)
    return sorted(files, key=lambda f: f["path"])


def _check_output(files):
    """The output is a Vercel build output whose functions need no file outside it."""
    if not any(f["path"] == OUTPUT + "config.json" for f in files):
        raise PackageError("the release holds no output/config.json, so it is not a Vercel build output")
    for item in files:
        if item["path"].endswith("/.vc-config.json"):
            try:
                config = json.loads(item["data"].decode("utf-8"))
            except (UnicodeDecodeError, RecursionError, ValueError):
                config = None
            if not isinstance(config, dict):
                raise PackageError(f"{item['path'][:80]!r} is not a JSON object")
            if config.get("filePathMap"):
                raise PackageError(f"{item['path'][:80]!r} needs files outside the package: "
                                   "build it with `vercel build --standalone`")
