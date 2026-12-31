# SPDX-License-Identifier: AGPL-3.0-only
"""Build the two commands offline from a clean Git checkout."""

# One rename publishes a complete set from one commit. Outside the compiler,
# time is linear in the bytes copied and packed. Memory holds one module or
# one program and its tar file at a time. The target list is fixed.

import argparse
import binascii
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile


TARGETS = [(system, arch) for system in ("linux", "darwin", "windows")
           for arch in ("amd64", "arm64")] + [("solaris", "amd64")]
# The oldest Go in go.mod is enough to compile. A release uses this patch version,
# because the later ones repair the cryptography and the runtime inside the programs.
# Raise it before each release, together with the README and the workflow.
GO = (1, 27, 5)
PROJECT = "github.com/husnain-ce/post-quantum-toolkit"
MODULES = {"hfc": PROJECT + "/kit/go", "pqplay": PROJECT + "/pqplay"}


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="checkout root (defaults to the parent of release)")
    parser.add_argument("--pqplay", type=Path, default=Path("pqplay"),
                        help="playground module under the root (default pqplay)")
    parser.add_argument("--hfc", type=Path, default=Path("kit/go"),
                        help="file command module under the root (default kit/go)")
    parser.add_argument("--out", required=True, type=Path,
                        help="absent or empty directory in an existing private folder")
    return parser.parse_args(argv)


def git(root, *args, stdin=None):
    # Never update the checkout's index or fetch objects from a partial clone.
    return subprocess.check_output(
        ["git", "--no-optional-locks", "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
        cwd=root, input=stdin,
        env=dict(PATH=os.environ["PATH"], TMPDIR=tempfile.gettempdir(),
                 GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
                 GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull))


def revision(root, stage=None):
    if git(root, "rev-parse", "--show-prefix").strip():
        raise ValueError("--root must be the Git checkout root")
    head = git(root, "rev-parse", "--verify", "HEAD").decode().strip()
    paths = ["."]
    if stage and stage.is_relative_to(root):
        paths.append(":(exclude,literal)" + stage.relative_to(root).as_posix())
    if git(root, "status", "--porcelain=v1", "--untracked-files=all",
           "--ignore-submodules=none", "--", *paths):
        raise ValueError("dirty checkout, including staged or untracked files")
    return head


def snapshot(root, head, folder, dest):
    # Go would pick up ignored .go files in a checkout. Even git archive
    # can change line endings with core.autocrlf. Read raw blobs in one batch.
    relative = (root / folder).resolve(strict=True).relative_to(root)
    if relative == Path("."):
        raise ValueError("select a module below the checkout root")
    entries = git(root, "ls-tree", "-rz", f"{head}:{relative.as_posix()}")
    paths = []
    for record in entries.rstrip(b"\0").split(b"\0"):
        metadata, name = record.split(b"\t", 1)
        mode, kind, oid = metadata.split()
        path = Path(os.fsdecode(name))
        if (mode not in (b"100644", b"100755") or kind != b"blob"
                or path.is_absolute() or ".." in path.parts):
            raise ValueError(f"expected a regular file inside {folder}: {path}")
        paths.append((oid, dest / path))
    request = b"".join(oid + b"\n" for oid, _ in paths)
    data = io.BytesIO(git(root, "cat-file", "--batch", stdin=request))
    for oid, path in paths:
        actual, kind, size = data.readline().split()
        if actual != oid or kind != b"blob":
            raise ValueError(f"wrong Git object for {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(data.read(int(size)))
        if data.read(1) != b"\n":
            raise ValueError(f"incomplete Git object for {path}")


def check_output(out):
    if out.is_symlink() or (out.exists() and (not out.is_dir() or any(out.iterdir()))):
        raise ValueError(f"output must be absent or an empty directory, never a link: {out}")


@contextmanager
def staging(out):
    check_output(out)
    with tempfile.TemporaryDirectory(prefix=".release-", dir=out.parent) as temp:
        work = Path(temp)
        files = work / "files"
        files.mkdir()
        yield work, files
        check_output(out)
        # On POSIX, a directory rename cannot overwrite even a dangling
        # symlink or a directory another builder has already filled.
        files.rename(out)


def environment(work):
    # Start with an allowlist. GOFLAGS, per-user defaults, CPU tuning,
    # workspace replacements and executable cache helpers can change a build.
    return dict(PATH=os.environ["PATH"], HOME=str(work), TMPDIR=str(work),
                GOENV="off", GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off",
                GOSUMDB="off", GOVCS="*:off", CGO_ENABLED="0", GOMAXPROCS="2",
                GOCACHE=str(work / "cache"), GOMODCACHE=str(work / "modules"))


def check_version(source, actual):
    text = (source / "go.mod").read_text(encoding="utf-8")
    versions = re.findall(r"^[ \t]*go[ \t]+(\d+\.\d+\.\d+)[ \t]*(?://.*)?$", text, re.M)
    if len(versions) != 1:
        raise ValueError(f"{source}/go.mod must specify a single Go patch version")
    if tuple(map(int, versions[0].split("."))) > GO:
        raise ValueError(f"{source}/go.mod needs go{versions[0]}, newer than the release version")
    wanted = "go" + ".".join(map(str, GO))
    if actual != wanted:
        raise ValueError(f"a release is built with exactly {wanted}, found {actual}")


def dependencies(source, env):
    # Ignore extracted modules and cached hashes. Let Go verify the ZIPs
    # against the committed sums in a private cache before compiling.
    gopath = os.environ.get("GOPATH", "").split(os.pathsep)[0] or Path.home() / "go"
    cache = Path(os.environ.get("GOMODCACHE") or Path(gopath) / "pkg/mod")
    for line in (source / "go.sum").read_text(encoding="ascii").splitlines():
        module, version, digest = line.split()
        if version.endswith("/go.mod"):
            continue
        if module not in ("golang.org/x/crypto", "golang.org/x/sys") or not re.fullmatch(
                r"v\d+\.\d+\.\d+", version):
            raise ValueError(f"check the notices before adding {module} {version}")
        name = Path("cache/download") / module / "@v" / (version + ".zip")
        local = Path(env["GOMODCACHE"]) / name
        local.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(cache / name, local)
        local.with_suffix(".ziphash").write_bytes(digest.encode("ascii"))
        with zipfile.ZipFile(local) as z:
            local.with_suffix(".mod").write_bytes(z.read(f"{module}@{version}/go.mod"))
    subprocess.run(["go", "mod", "verify"], cwd=source, env=env, check=True)


def compile_program(source, binary, program, system, arch, version, env):
    subprocess.run(["go", "build", "-p", "2", "-trimpath", "-buildvcs=false",
                    "-mod=readonly", "-modcacherw", "-ldflags=-s -w -buildid=",
                    "-o", binary, "./cmd/" + program], cwd=source,
                   env=dict(env, GOOS=system, GOARCH=arch), check=True)
    # Read the build information as data, even for the host target.
    info = json.loads(subprocess.check_output(
        ["go", "version", "-m", "-json", binary], env=env, cwd=source))
    settings = {pair["Key"]: pair["Value"] for pair in info["Settings"]}
    expected = {"GOOS": system, "GOARCH": arch, "CGO_ENABLED": "0", "-trimpath": "true"}
    if (info["GoVersion"] != version or info["Main"]["Path"] != MODULES[program]
            or info["Path"] != MODULES[program] + "/cmd/" + program
            or not expected.items() <= settings.items() or "vcs" in settings):
        raise ValueError(f"unexpected Go build information for {program} {system}/{arch}")


def documents(source, program, goroot, version, system, arch):
    files = {"LICENSE": (source / "LICENSE").read_bytes()}
    prefix = ".\\" if system == "windows" else "./"
    command = prefix + program + (".exe" if system == "windows" else "")
    if program == "pqplay":
        for name in ("finch.json", "reed.json"):
            files[name] = (source / "examples" / name).read_bytes()
        files["NOTICE"] = (source / "NOTICE").read_bytes()
        notices = (source / "THIRD_PARTY_NOTICES").read_bytes()
        files["THIRD_PARTY_NOTICES"] = re.sub(
            rb"reference build go[0-9.]+", b"archive build " + version.encode(), notices)
        example = f"""Both commands work offline with no servers.
{command} list
{command} score finch.json reed.json
"""
    else:
        files["THIRD_PARTY_NOTICES"] = (
            f"Go runtime and standard library ({version})\n\n".encode()
            + (goroot / "LICENSE").read_bytes() + b"\n" + (goroot / "PATENTS").read_bytes())
        example = f"""Draft format. Reviewed by its authors only, not by an outside cryptographer.
Try this in a private folder with disposable data. Keep reader.key private.
{command} keygen encryption --suite hybrid-x25519 --out reader.key
{command} policy --purpose demo --suite hybrid-x25519 --out policy
{command} seal --policy policy --purpose demo --to reader.key.pub --in README.txt --out demo.hfc
{command} open --policy policy --purpose demo --key reader.key --in demo.hfc --out copy.txt
Compare copy.txt with README.txt.
"""
    files["README.txt"] = (
        f"{program} for {system}/{arch}, built with {version}\n"
        "SPDX-License-Identifier: AGPL-3.0-only\n"
        "See LICENSE and THIRD_PARTY_NOTICES.\n"
        f"The source is at https://{PROJECT}, under the tag of this release.\n\n" + example).encode()
    return files


def write_gzip(path, data):
    # A compressor's choices can vary with the host zlib. Use stored blocks
    # in both formats. Each gzip block has a final bit, length and complement.
    with path.open("xb") as stream:
        stream.write(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")
        for start in range(0, len(data), 65535):
            block = data[start:start + 65535]
            size = len(block)
            stream.write(struct.pack("<BHH", start + size == len(data), size, size ^ 65535))
            stream.write(block)
        stream.write(struct.pack("<II", binascii.crc32(data), len(data)))


def pack(path, executable, contents):
    def mode(name):
        return 0o755 if name == executable else 0o644

    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "x") as archive:
            for name in sorted(contents):
                info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | mode(name)) << 16
                archive.writestr(info, contents[name], compress_type=zipfile.ZIP_STORED)
    else:
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in sorted(contents):
                info = tarfile.TarInfo(name)
                info.mode = mode(name)
                info.size = len(contents[name])
                archive.addfile(info, io.BytesIO(contents[name]))
        write_gzip(path, data.getbuffer())


def manifest(files):
    lines = []
    for path in sorted(files.iterdir()):
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        lines.append(f"{digest}  {path.name}\n")
    (files / "SHA256SUMS").write_bytes("".join(lines).encode("ascii"))


def main(args):
    root = args.root.resolve(strict=True)
    # Resolve the parent, keeping a symlink at the final name visible.
    out = args.out.parent.resolve(strict=True) / args.out.name
    head = revision(root)
    with staging(out) as (work, files):
        env = environment(work)
        go = json.loads(subprocess.check_output(
            ["go", "env", "-json", "GOVERSION", "GOROOT"], cwd=work, env=env))
        version = go["GOVERSION"]
        for program in MODULES:
            snapshot(root, head, getattr(args, program), work / program)
            check_version(work / program, version)
        dependencies(work / "pqplay", env)
        for system, arch in TARGETS:
            for program in MODULES:
                extension = ".zip" if system == "windows" else ".tar.gz"
                name = program + (".exe" if system == "windows" else "")
                path = files / f"{program}-{system}-{arch}{extension}"
                source, binary = work / program, work / ("bin-" + name)
                compile_program(source, binary, program, system, arch, version, env)
                contents = documents(source, program, Path(go["GOROOT"]), version, system, arch)
                contents[name] = binary.read_bytes()
                pack(path, name, contents)
                print(path.name, path.stat().st_size, "bytes", flush=True)
        manifest(files)
        if revision(root, work) != head:
            raise ValueError("checkout changed during the build")


if __name__ == "__main__":
    try:
        main(arguments(sys.argv[1:]))
    except (OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError,
            zipfile.BadZipFile, KeyError) as error:
        sys.exit(f"release: {error}")
