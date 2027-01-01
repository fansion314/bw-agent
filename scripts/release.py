#!/usr/bin/env python3
"""Resolve, sign, publish and verify the GitHub release for one exact tag."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.request


REPO = "fansion314/bw-agent"
KEYRING = "https://raw.githubusercontent.com/fansion314/packages/main/arch/keys/fansionia.gpg"
PKGREL = "1"
TAG_PATTERN = r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"


def api(endpoint, *options):
    return json.loads(subprocess.check_output([
        "gh", "api", "--hostname", "github.com", "-H", "Cache-Control: no-cache",
        *options, f"repos/{REPO}/{endpoint}",
    ]))


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def find_release(tag):
    pages = api("releases?per_page=100", "--paginate", "--slurp")
    matches = [release for page in pages for release in page if release["tag_name"] == tag]
    if len(matches) > 1:
        raise ValueError(f"Multiple releases exist for {tag}")
    return matches[0] if matches else None


def verify_tag(tag, tag_object):
    ref = api(f"git/ref/tags/{tag}")
    if ref["ref"] != f"refs/tags/{tag}" or ref["object"]["sha"] != tag_object:
        raise ValueError(f"Tag {tag} changed during the workflow")


def resolve(tag):
    ref = f"refs/tags/{tag}"
    tag_object = git("rev-parse", "--verify", ref)
    commit = git("rev-parse", "--verify", f"{ref}^{{commit}}")
    git("merge-base", "--is-ancestor", commit, "refs/remotes/origin/main")
    if os.environ["GITHUB_REF"].startswith("refs/tags/"):
        trigger_commit = git("rev-parse", "--verify", f'{os.environ["GITHUB_SHA"]}^{{commit}}')
        if os.environ["GITHUB_REF"] != ref or trigger_commit != commit:
            raise ValueError("The requested tag differs from the triggering tag or commit")
    version = tomllib.loads(git("show", f"{commit}:Cargo.toml"))["package"]["version"]
    if tag != f"v{version}":
        raise ValueError(f"Tag {tag} does not match Cargo.toml version {version}")
    verify_tag(tag, tag_object)
    existing = find_release(tag)
    if existing:
        if existing["draft"]:
            raise ValueError(f"An existing draft for {tag} requires manual inspection")
        if existing["prerelease"] or os.environ["GITHUB_EVENT_NAME"] != "workflow_dispatch":
            raise ValueError(f"{tag} already has a release")
    outputs = {
        "tag": tag, "commit": commit, "tag_object": tag_object,
        "version": version, "pkgrel": PKGREL, "mode": "notify" if existing else "publish",
    }
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        for key, value in outputs.items():
            print(f"{key}={value}", file=output)


def payload_names(tag):
    version = tag[1:]
    return (
        f"bw-agent-{version}-{PKGREL}-x86_64.pkg.tar.zst",
        f"bw-agent-{version}-{PKGREL}-aur.tar.gz",
        f"bw-agent-{version}-macos-arm64-r{PKGREL}.tar.gz",
        f"bw-agent-{version}-linux-x86_64-gnu-r{PKGREL}.tar.gz",
    )


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_filenames(directory, names):
    entries = list(directory.iterdir())
    if {entry.name for entry in entries} != set(names) or any(
        entry.is_symlink() or not entry.is_file() or not entry.stat().st_size for entry in entries
    ):
        raise ValueError(f"Unexpected, missing or empty release files. Expected {sorted(names)}, got {sorted(p.name for p in entries)}")


def verify_aur(directory, tag, commit, package_digest):
    package, aur, _, _ = payload_names(tag)
    source_ref = f"bw-agent::git+https://github.com/{REPO}.git#commit={commit}"
    names = {"bw-agent", "bw-agent-bin"}
    with tarfile.open(directory / aur, "r:gz") as archive:
        members = archive.getmembers()
        expected = {f"aur/{name}/{filename}" for name in names for filename in ("PKGBUILD", ".SRCINFO")}
        if len(members) != len(expected) or {item.name for item in members} != expected or any(
            not item.isfile() or not 0 < item.size <= 64 * 1024 for item in members
        ):
            raise ValueError("Unexpected AUR bundle contents")
        for name in names:
            with archive.extractfile(f"aur/{name}/.SRCINFO") as stream:
                lines = {line.strip() for line in stream.read().decode().splitlines()}
            required = {f"pkgbase = {name}", f"pkgname = {name}", f"pkgver = {tag[1:]}",
                        f"pkgrel = {PKGREL}", "arch = x86_64"}
            if name == "bw-agent":
                required.add(f"source = {source_ref}")
            else:
                required.update({
                    f"source_x86_64 = https://github.com/{REPO}/releases/download/{tag}/{package}",
                    f"sha256sums_x86_64 = {package_digest}",
                })
            if not required.issubset(lines):
                raise ValueError(f"AUR {name} metadata differs from the release")
    print(f"Verified both AUR recipes for {tag} against the exact commit and package SHA-256")


def verify_unsigned_aur(tag, directory, commit):
    package = directory / payload_names(tag)[0]
    verify_aur(directory, tag, commit, sha256(package))


def sidecar(name, digest):
    return f"{digest}  {name}\n"


def verify_assets(directory, tag, commit):
    package, *other_payloads = payload_names(tag)
    files = [package, *other_payloads, f"{package}.sig"]
    names = [*files, *(f"{name}.sha256" for name in files)]
    verify_filenames(directory, names)
    facts = {
        name: ((directory / name).stat().st_size, f"sha256:{sha256(directory / name)}")
        for name in names
    }
    for name in files:
        digest = facts[name][1].removeprefix("sha256:")
        if (directory / f"{name}.sha256").read_text() != sidecar(name, digest):
            raise ValueError(f"SHA-256 sidecar mismatch for {name}")
    verify_aur(directory, tag, commit, facts[package][1].removeprefix("sha256:"))
    return facts


def signing_keys(records):
    keys = {}
    for line in records.splitlines():
        fields = line.split(":")
        if fields[0] in ("sec", "ssb", "pub", "sub"):
            key = fields
        elif fields[0] == "fpr":
            keys[fields[9]] = key
    return keys


def check_signing_key(records, fingerprint, *, signing):
    keys = signing_keys(records)
    primaries = [fields for fields in keys.values() if fields[0] in ("sec", "pub")]
    subkey = keys.get(fingerprint)
    if len(primaries) != 1 or not subkey or subkey[0] not in ("ssb", "sub") or "s" not in subkey[11]:
        raise ValueError("The configured fingerprint must identify a dedicated signing subkey")
    primary = primaries[0]
    if signing and (primary[14] != "#" or subkey[14] != "+" or
                    sum(fields[14] == "+" for fields in keys.values()) != 1):
        raise ValueError("Import only the dedicated signing subkey with a stub primary")
    now = int(time.time())
    cutoff = now + (45 * 86400 if signing else 0)
    for fields in (primary, subkey):
        if fields[1][:1] in {"r", "e", "d", "i", "n"} or "D" in fields[11] or int(fields[5]) > now:
            raise ValueError("The signing subkey or its primary key is unusable")
        expiry = int(fields[6] or "0")
        if expiry and expiry <= cutoff:
            if signing:
                raise ValueError("The signing subkey or its primary expires within 45 days")
            raise ValueError("The signing subkey or its primary has expired")


def verify_gpg(package, *, sign=False):
    fingerprint = os.environ["ARCH_SIGNING_KEY_ID"].upper()
    if not re.fullmatch(r"(?:[0-9A-F]{40}|[0-9A-F]{64})", fingerprint):
        raise ValueError("ARCH_SIGNING_KEY_ID must be the full signing subkey fingerprint")
    signature = f"{package}.sig"
    environment = {key: val for key, val in os.environ.items() if not key.startswith("ARCH_SIGNING_")}
    with tempfile.TemporaryDirectory(prefix="bw-agent-gpg-") as home:
        args = ["gpg", "--homedir", home, "--no-options", "--batch", "--no-tty"]
        try:
            if sign:
                subprocess.check_output(
                    [*args, "--import"], input=os.environ["ARCH_SIGNING_PRIVATE_KEY"].encode(),
                    env=environment,
                )
                key_query = ["--with-secret", "--list-secret-keys"]
            else:
                with urllib.request.urlopen(KEYRING, timeout=30) as response:
                    public_keyring = response.read()
                subprocess.check_output([*args, "--import"], input=public_keyring, env=environment)
                key_query = ["--list-keys", fingerprint]
            records = subprocess.check_output(
                [*args, "--with-colons", "--with-fingerprint", "--with-subkey-fingerprint", *key_query],
                env=environment, text=True,
            )
            check_signing_key(records, fingerprint, signing=sign)
            if sign:
                subprocess.check_output([
                    *args, "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--local-user",
                    f"{fingerprint}!", "--detach-sign", "--output", signature, str(package),
                ], input=os.environ["ARCH_SIGNING_PASSPHRASE"].encode() + b"\n", env=environment)
            status = subprocess.check_output([
                *args, "--no-auto-key-retrieve", "--status-fd", "1", "--verify", signature, str(package),
            ], env=environment, text=True)
            if not any(line.startswith(f"[GNUPG:] VALIDSIG {fingerprint} ") for line in status.splitlines()):
                raise ValueError("Detached signature came from an unexpected subkey")
        finally:
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "gpg-agent"],
                           env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def sign_assets(tag, directory, commit):
    unsigned = payload_names(tag)
    package = unsigned[0]
    verify_filenames(directory, unsigned)
    verify_unsigned_aur(tag, directory, commit)
    verify_gpg(directory / package, sign=True)
    for name in (*unsigned, f"{package}.sig"):
        (directory / f"{name}.sha256").write_text(sidecar(name, sha256(directory / name)))


def verify_release(release, tag, draft, expected):
    if not release or release["tag_name"] != tag or release["prerelease"] or release["draft"] != draft:
        raise ValueError(f"Unexpected release state for {tag}")
    assets = release["assets"]
    actual = {asset["name"]: (asset["size"], asset.get("digest")) for asset in assets
              if asset["state"] == "uploaded"}
    return len(assets) == len(expected) and actual == expected


def publish(tag, directory, commit, tag_object):
    expected = verify_assets(directory, tag, commit)
    verify_tag(tag, tag_object)
    if find_release(tag):
        raise ValueError(f"A draft or published release already exists for {tag}")
    # The tag already exists and is verified before and after the upload.
    # Let GitHub resolve it directly when the workflow runs from a newer main.
    subprocess.run([
        "gh", "release", "create", tag, "-R", f"github.com/{REPO}", "--draft", "--verify-tag",
        "--title", tag, "--notes", f"Built from commit {commit}.",
        *(str(directory / name) for name in expected),
    ], check=True)
    draft = find_release(tag)
    if not draft or not draft["draft"]:
        raise ValueError(f"GitHub did not return a draft for {tag}")
    release_id = draft["id"]
    for attempt in range(10):
        draft = api(f"releases/{release_id}")
        if verify_release(draft, tag, True, expected):
            break
        if attempt == 9:
            raise ValueError("Draft asset hashes or sizes differ; retained the draft for inspection")
        time.sleep(3)
    verify_tag(tag, tag_object)
    matching_draft = find_release(tag)
    if not matching_draft or matching_draft["id"] != release_id or not verify_release(
        matching_draft, tag, True, expected
    ):
        raise ValueError("Draft changed after verification")
    print(f"Verified {len(expected)} draft assets by size and SHA-256")
    published = api(f"releases/{release_id}", "--method", "PATCH", "-F", "draft=false")
    if published["draft"] or published["id"] != release_id or published["tag_name"] != tag:
        raise ValueError("Unexpected response to release publication")


def verify_published(tag, directory, commit, tag_object):
    release = find_release(tag)
    if not release or release["draft"] or release["prerelease"]:
        raise ValueError(f"No stable published release found for {tag}")
    directory.mkdir()
    subprocess.run([
        "gh", "release", "download", tag, "-R", f"github.com/{REPO}", "-D", str(directory),
    ], check=True)
    expected = verify_assets(directory, tag, commit)
    verify_gpg(directory / payload_names(tag)[0])
    verify_tag(tag, tag_object)
    current = find_release(tag)
    if not current or current["id"] != release["id"] or not verify_release(current, tag, False, expected):
        raise ValueError("Published assets changed or their size or SHA-256 differs")
    print(f"Verified {len(expected)} published assets and the detached Arch signature")


def main():
    action, tag, *args = sys.argv[1:]
    if not re.fullmatch(TAG_PATTERN, tag):
        raise ValueError(f"Expected a stable vX.Y.Z tag, got {tag!r}")
    if action == "resolve":
        resolve(tag)
    else:
        directory, commit, *rest = args
        commands = {"sign": sign_assets, "publish": publish, "verify-aur": verify_unsigned_aur,
                    "verify-published": verify_published}
        commands[action](tag, Path(directory), commit, *rest)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, tarfile.TarError) as error:
        sys.exit(str(error))
