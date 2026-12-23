import os
from pathlib import Path
import re
import subprocess
import textwrap
import unittest


RELEASE_DIR = (
    Path(__file__).resolve().parents[1] / "cd/gitlab/jobs/release/maven"
)


def script_block(filename, job):
    template = (RELEASE_DIR / filename).read_text(encoding="utf-8")
    match = re.search(
        rf"^{re.escape(job)}:\n  script:\n    - \|\n((?:      .*\n|\n)+)",
        template,
        re.MULTILINE,
    )
    if match is None:
        raise AssertionError(f"Missing script for {job}")
    return textwrap.dedent(match.group(1))


class MavenReleaseVersionTest(unittest.TestCase):
    def run_preflight(self, version):
        script = script_block(
            "maven-release-plugin-scripts.yml", ".maven-release-plugin-preflight"
        )
        return subprocess.run(
            ["bash", "-eu", "-c", """
                git() {
                  if [ "$1" = ls-remote ] && [ "$3" = --tags ]; then return 1; fi
                  if [ "$1" = rev-parse ]; then echo test-commit; fi
                  return 0
                }
            """ + script],
            env={
                **os.environ,
                "CI_COMMIT_BRANCH": "v2develop",
                "RELEASE_MODE": "develop",
                "RELEASE_DEVELOP_MODE": "develop",
                "RELEASE_SUPPORT_MODE": "support",
                "RELEASE_DEVELOP_BRANCH_REGEX_BASH": "^(v2)?develop$",
                "RELEASE_DEVELOP_ODD_MAJOR_ONLY": "true",
                "RELEASE_MAIN_BRANCH": "master",
                "RELEASE_VERSION": version,
                "SNAPSHOT_VERSION": "v2-1.1-SNAPSHOT",
                "GITLAB_TOKEN": "test-token",
                "CI_SERVER_HOST": "example.invalid",
                "CI_PROJECT_PATH": "group/project",
            },
            text=True,
            capture_output=True,
        )

    def test_develop_release_uses_major_after_optional_v2_prefix(self):
        for version in ("1.0-RC", "v2-1.0-RC"):
            with self.subTest(version=version):
                result = self.run_preflight(version)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"release version={version}", result.stdout)
                self.assertIn(f"release branch=release-{version}", result.stdout)
                self.assertIn(f"pre-release-{version}", result.stdout)

        for version in ("2.0-RC", "v2-2.0-RC", "v2-foo.0-RC", "v3-1.0-RC"):
            with self.subTest(version=version):
                result = self.run_preflight(version)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("ERROR:", result.stdout)

    def test_rollback_parses_prefixed_and_numeric_versions(self):
        script = script_block(
            "maven-release-rollback-helpers-detection.yml",
            ".maven-release-rollback-helpers-detection",
        )
        script = script[script.rindex('RELEASE_MAJOR="${RELEASE_VERSION#v2-}"'):]
        for version, major in (("v2-1.0-RC", "1"), ("13.2", "13")):
            with self.subTest(version=version):
                result = subprocess.run(
                    ["bash", "-eu", "-c", script + '\nprintf "%s\\n" "$RELEASE_MAJOR"\n'],
                    env={**os.environ, "RELEASE_VERSION": version},
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.strip(), major)

        result = subprocess.run(
            ["bash", "-eu", "-c", script],
            env={**os.environ, "RELEASE_VERSION": "v2-foo.0-RC"},
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not parse major version", result.stdout)


if __name__ == "__main__":
    unittest.main()
