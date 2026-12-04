"""Production builds must not enable test-only dependency features."""

from pathlib import Path
import subprocess
import tomllib
import unittest


ROOT = Path(__file__).parents[1]


def manifest(path):
    return tomllib.loads((ROOT / path).read_text())


def production_features(package):
    """Resolved features of `package` in the production dependency graph."""
    output = subprocess.check_output([
        "cargo", "tree", "--locked", "--workspace", "--exclude", "maki-test-support",
        "--target", "all", "--edges", "normal,build", "--invert", package,
        "--depth", "0", "--prefix", "none", "--format", "{f}",
    ], cwd=ROOT, text=True)
    if not output.strip():
        raise AssertionError(f"expected {package} in the production graph")
    return {feature for line in output.splitlines() for feature in line.split(",") if feature}


class TokioFeatureContract(unittest.TestCase):
    def test_workspace_tokio_omits_test_util(self):
        # `test-util` makes the runtime clock pausable and is meant for
        # tests only; through the workspace dependency it reached every
        # production build, including the nbdkit plugin.
        features = manifest("Cargo.toml")["workspace"]["dependencies"]["tokio"]["features"]
        self.assertNotIn("test-util", features)

    def test_normal_and_build_dependencies_do_not_activate_test_util(self):
        features = subprocess.check_output([
            "cargo", "tree", "--locked", "--workspace", "--exclude", "maki-test-support",
            "--target", "all", "--edges", "normal,build", "--invert", "tokio",
            "--depth", "0", "--prefix", "none", "--format", "{f}",
        ], cwd=ROOT, text=True)
        self.assertTrue(features.strip(), "expected the production Tokio dependency")
        for line in features.splitlines():
            self.assertNotIn("test-util", line.split(","))

    def test_crates_with_paused_clock_tests_request_test_util_as_dev_dependency(self):
        for crate in sorted((ROOT / "crates").iterdir()):
            tests = list(crate.glob("tests/*.rs")) + list(crate.glob("src/**/*.rs"))
            paused = any(
                "start_paused" in text or "time::pause" in text or "time::advance" in text
                for text in (path.read_text() for path in tests)
            )
            if not paused:
                continue
            dev = manifest(crate.relative_to(ROOT) / "Cargo.toml").get("dev-dependencies", {})
            tokio = dev.get("tokio", {})
            self.assertIn(
                "test-util",
                tokio.get("features", []) if isinstance(tokio, dict) else [],
                f"{crate.name} uses tokio's paused clock in tests",
            )


class UnusedFeatureContract(unittest.TestCase):
    """Features no code uses stay out of the plugin and the root helper."""

    def test_reqwest_adds_no_root_store_and_no_json_helpers(self):
        # Both client builders hand reqwest a preconfigured rustls
        # configuration, so reqwest's own root store is never consulted, and
        # no request or response goes through its JSON helpers.
        features = production_features("reqwest")
        self.assertIn("rustls-tls-manual-roots", features)
        for unused in ("json", "rustls-tls", "rustls-tls-webpki-roots",
                       "rustls-tls-webpki-roots-no-provider", "rustls-tls-native-roots"):
            self.assertNotIn(unused, features)

    def test_aes_gcm_siv_does_not_bring_its_own_random_source(self):
        # Nonces come from `rand`; the AEAD's getrandom feature only added a
        # second rand_core line.
        self.assertNotIn("getrandom", production_features("aes-gcm-siv"))
        common = production_features("crypto-common")
        self.assertNotIn("getrandom", common)
        self.assertNotIn("rand_core", common)

    def test_tracing_subscriber_omits_ansi_and_keeps_the_log_bridge(self):
        # Every subscriber is built with `.with_ansi(false)`. The `log`
        # bridge stays: maki-core caps the `log` records of tungstenite and
        # reqwest, which reach it only through the LogTracer `try_init`
        # installs with that feature.
        features = production_features("tracing-subscriber")
        self.assertNotIn("ansi", features)
        self.assertNotIn("nu-ansi-term", features)
        self.assertIn("tracing-log", features)
        self.assertIn("env-filter", features)


if __name__ == "__main__":
    unittest.main()
