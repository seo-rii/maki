"""The dependency shapes that only Cargo.toml comments state otherwise.

The root helper (`maki-attach`, built on `maki-privileged`) must never link
code that can handle key material (SPEC §6, PRIV-010): no workspace crate
but `maki-privileged`, and no cryptographic, hashing, random-number or TLS
crate anywhere in its normal and build dependencies. The production graph
keeps one `webpki-roots` line (`crates/maki-crypto/Cargo.toml`), no
`aws-lc` beside the ring backend, and none of the server side of tonic, whose
default features the gRPC client does not take
(`crates/maki-crypto-grpc/Cargo.toml`). A crate it builds in more than one
version is one of the accepted duplicates below, each with the reason the
project cannot drop a copy.
"""

from pathlib import Path
import json
import re
import subprocess
import unittest


ROOT = Path(__file__).parents[1]

HELPER = "maki-attach"
HELPER_WORKSPACE_CRATES = {"maki-attach", "maki-privileged"}

# Crates that implement or exist to support cryptography, hashing, random
# numbers or TLS. `zeroize` is deliberately absent: it only erases memory,
# and the vendored serde_json the helper uses depends on it.
CRYPTO_CRATE = re.compile(r"""^(?:
    maki-crypto.* | ring | rustls(?:-.*)? | tokio-rustls | hyper-rustls
    | webpki(?:-.*)? | aws-lc(?:-.*)? | openssl(?:-.*)? | native-tls | boring(?:-.*)?
    | aes(?:-.*)? | chacha20.* | xchacha20.* | salsa20 | poly1305 | ghash | polyval
    | cipher | aead | ctr | universal-hash
    | sha1(?:_smol)? | sha-1 | sha2 | sha3 | md-5 | md5 | blake2.* | blake3 | keccak
    | digest | block-buffer | crypto-common | hmac | hkdf | pbkdf2 | argon2 | scrypt
    | subtle | crypto-bigint | elliptic-curve | ecdsa | ed25519.* | x25519.* | curve25519.*
    | p256 | p384 | p521 | rsa | der | spki | pkcs\d+ | sec1
    | rand(?:_.*)? | getrandom
)$""", re.VERBOSE)


def cargo_tree(*arguments):
    """`(name, version)` of every package `cargo tree` prints."""
    output = subprocess.check_output([
        "cargo", "tree", "--locked", "--target", "all", "--edges", "normal,build",
        "--prefix", "none", "--format", "{p}", *arguments,
    ], cwd=ROOT, text=True)
    packages = set()
    for line in output.splitlines():
        fields = line.split()
        if fields:
            packages.add((fields[0], fields[1].removeprefix("v")))
    return packages


def helper_closure(*packages):
    """Names in the helper's tree when `packages` are built together.

    Cargo compiles a crate once per build with the union of the features
    every selected package asks for, so a package built beside the helper
    can turn on an optional dependency the helper then links too.
    """
    output = subprocess.check_output([
        "cargo", "tree", "--locked", "--target", "all", "--edges", "normal,build",
        "--prefix", "depth", "--no-dedupe", "--format", "{p}",
        *(argument for package in packages for argument in ("-p", package)),
    ], cwd=ROOT, text=True)
    names = set()
    inside = False
    for line in output.splitlines():
        match = re.match(r"(\d+)(\S+)", line)
        if not match:
            continue
        if match.group(1) == "0":
            inside = match.group(2) == HELPER
        if inside:
            names.add(match.group(2))
    return names


def workspace_members():
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--no-deps", "--format-version", "1",
    ], cwd=ROOT, text=True))
    return {package["name"] for package in metadata["packages"]}


def refused_in_helper(name, members):
    if name in members:
        return name not in HELPER_WORKSPACE_CRATES
    return CRYPTO_CRATE.match(name) is not None


class RefusalRule(unittest.TestCase):
    # The rule itself, so that a pattern that matches nothing cannot let
    # the closure test pass.
    def test_crypto_and_other_workspace_crates_are_refused(self):
        members = {"maki-attach", "maki-privileged", "maki-format", "maki-backing"}
        for name in ["maki-format", "maki-backing", "maki-crypto", "maki-crypto-local",
                     "ring", "rustls", "rustls-pki-types", "rustls-webpki", "webpki-roots",
                     "aws-lc-rs", "aws-lc-sys", "openssl-sys", "aes-gcm", "chacha20poly1305",
                     "sha2", "hmac", "digest", "rand", "rand_core", "getrandom"]:
            self.assertTrue(refused_in_helper(name, members), name)

    def test_the_helpers_own_dependencies_are_accepted(self):
        members = {"maki-attach", "maki-privileged", "maki-format"}
        for name in ["maki-attach", "maki-privileged", "libc", "serde", "serde_json",
                     "toml", "tracing", "tracing-subscriber", "thiserror", "zeroize",
                     "regex-automata", "windows-sys"]:
            self.assertFalse(refused_in_helper(name, members), name)


class HelperClosureContract(unittest.TestCase):
    def assert_clean(self, names, members):
        # The closure was read: the helper, its library and a dependency of
        # each (libc only on Unix, hence `--target all`).
        self.assertTrue({"maki-attach", "maki-privileged", "libc", "serde_json"} <= names, names)
        self.assertEqual(
            sorted(name for name in names if refused_in_helper(name, members)), [],
            "maki-attach must not depend on these (PRIV-010)")

    def test_the_root_helper_links_no_crypto_and_no_other_workspace_crate(self):
        members = workspace_members()
        self.assertTrue(HELPER_WORKSPACE_CRATES <= members)
        self.assert_clean({name for name, _ in cargo_tree("-p", HELPER)}, members)

    def test_built_beside_the_released_packages_too(self):
        # The release builds the helper together with the daemon and the
        # plugin, whose features reach the dependencies they share with it.
        from scripts.prepare_release import RELEASE_PACKAGES

        self.assertIn(HELPER, RELEASE_PACKAGES)
        self.assertTrue(set(RELEASE_PACKAGES) - {HELPER}, RELEASE_PACKAGES)
        self.assert_clean(helper_closure(*RELEASE_PACKAGES), workspace_members())


def features_of(package):
    """The features of `package` enabled in the production graph."""
    output = subprocess.check_output([
        "cargo", "tree", "--locked", "--workspace", "--exclude", "maki-test-support",
        "--target", "all", "--edges", "normal,build", "--invert", package,
        "--depth", "0", "--prefix", "none", "--format", "{f}",
    ], cwd=ROOT, text=True)
    return {feature for line in output.splitlines() for feature in line.split(",") if feature}


class ProductionTlsGraphContract(unittest.TestCase):
    def setUp(self):
        self.packages = cargo_tree("--workspace", "--exclude", "maki-test-support")

    def test_one_webpki_roots_line(self):
        versions = sorted(version for name, version in self.packages if name == "webpki-roots")
        self.assertEqual(len(versions), 1, versions)

    def test_no_aws_lc_beside_the_ring_backend(self):
        self.assertIn("ring", {name for name, _ in self.packages})
        self.assertEqual(
            sorted(name for name, _ in self.packages if name.startswith("aws-lc")), [])

    def test_no_grpc_server_in_the_client(self):
        # tonic's default `router` and `server` features brought axum,
        # matchit, a second socket2 line and hyper's server into every
        # production build, which only ever uses the client channel.
        names = {name for name, _ in self.packages}
        self.assertIn("tonic", names)
        self.assertEqual(sorted(names & {"axum", "axum-core", "matchit"}), [])
        socket2 = sorted(version for name, version in self.packages if name == "socket2")
        self.assertEqual(len(socket2), 1, socket2)
        hyper = features_of("hyper")
        self.assertIn("client", hyper)
        self.assertNotIn("server", hyper)


# The crates the production graph builds in more than one version, with the
# number of versions and why no copy can be dropped from this workspace. A
# new duplicate fails `DuplicateVersionsContract` until it is removed or
# recorded here; a copy that goes away fails it too, so the list stays true.
ACCEPTED_DUPLICATES = {
    # 0.2 through ring (rustls's backend); 0.3 through rand_core 0.9, from
    # rand 0.9, which the vendored tungstenite uses as well as Maki's
    # crates; 0.4 through uuid and tempfile. Moving maki-backing's own
    # `getrandom = "0.3"` to 0.4 drops no copy while rand 0.9 needs 0.3.
    "getrandom": 3,
    # The UEFI bindings of getrandom 0.3 (5.x) and 0.4 (6.x); only built
    # for UEFI targets.
    "r-efi": 2,
    # 0.52 through ring, 0.61 through tokio, mio, socket2, rustix and the
    # rest; only built for Windows targets.
    "windows-sys": 2,
    # 2 and 3, both only in proc-macros and their helper libraries, which
    # choose their own major (prost-derive, tracing-attributes and
    # zeroize_derive use 2; async-trait, serde_derive and tokio-macros 3).
    "syn": 2,
}


def duplicated(packages):
    """`{name: number of versions}` of the names `packages` holds twice or more."""
    versions = {}
    for name, version in packages:
        versions.setdefault(name, set()).add(version)
    return {name: len(found) for name, found in versions.items() if len(found) > 1}


class DuplicateVersionsContract(unittest.TestCase):
    def test_duplicates_are_counted_by_version(self):
        packages = {("a", "1.0.0"), ("a", "2.0.0"), ("b", "1.0.0"), ("c", "0.1.0"),
                    ("c", "0.2.0"), ("c", "0.3.0")}
        self.assertEqual(duplicated(packages), {"a": 2, "c": 3})

    def test_only_the_accepted_duplicates_are_built(self):
        packages = cargo_tree("--workspace", "--exclude", "maki-test-support")
        # The graph was read: the duplicated crate is in it.
        self.assertIn("getrandom", {name for name, _ in packages})
        self.assertEqual(
            duplicated(packages), ACCEPTED_DUPLICATES,
            "a crate built in more than one version must be removed or recorded, "
            "with the reason, in ACCEPTED_DUPLICATES")


if __name__ == "__main__":
    unittest.main()
