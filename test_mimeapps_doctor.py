#!/usr/bin/env python3
"""Tests for mimeapps_doctor.  Temp dirs only; no network, no writes
outside the temp tree."""

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mimeapps_doctor as md


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.config = os.path.join(self.home, ".config")
        self.apps = os.path.join(self.home, ".local", "share", "applications")
        self.sys_apps = os.path.join(self.home, "usr-share", "applications")
        self.etc_xdg = os.path.join(self.home, "etc-xdg")
        for d in (self.config, self.apps, self.sys_apps, self.etc_xdg):
            os.makedirs(d, exist_ok=True)
        self.env = {"PATH": "/usr/bin:/bin", "XDG_CURRENT_DESKTOP": ""}

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(text, bytes) else "w"
        with open(path, mode) as fh:
            fh.write(text)
        return path

    def mimeapps(self, text, where=None, name="mimeapps.list"):
        return self.write(os.path.join(where or self.config, name), text)

    def desktop(self, desktop_id, exec_line="/bin/true",
                mime="application/pdf;", where=None, extra=""):
        path = os.path.join(where or self.apps, desktop_id)
        return self.write(path,
                          "[Desktop Entry]\nType=Application\nName=X\n"
                          "Exec=%s\nMimeType=%s\n%s"
                          % (exec_line, mime, extra))

    def run_tool(self, query=None, desktop="", path=None):
        return md.run(home_override=self.home, desktop_override=desktop,
                      path_override=path, query=query, env=self.env)

    def findings(self, report, check=None, severity=None):
        out = report["findings"]
        if check:
            out = [f for f in out if f["check"] == check]
        if severity:
            out = [f for f in out if f["severity"] == severity]
        return out


class TestCleanAndMissing(Fixture):
    def test_clean_config_exit_0(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(report["summary"]["errors"], 0)
        self.assertEqual(report["findings"], [])

    def test_no_config_at_all_is_clean(self):
        report, code = self.run_tool(query="application/pdf")
        self.assertEqual(code, 0)
        self.assertIsNone(report["resolution"]["effective_default"])

    def test_missing_effective_default_is_error(self):
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=ghost.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 1)
        errs = self.findings(report, "missing-default", "error")
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["line"], 2)

    def test_missing_added_is_warn_only(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n"
                      "[Added Associations]\n"
                      "application/pdf=ghost.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(len(self.findings(report, "missing-association",
                                           "warn")), 1)

    def test_missing_second_default_is_warn_not_error(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;ghost.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(self.findings(report, severity="error"), [])
        self.assertEqual(len(self.findings(report, "missing-association")),
                         1)

    def test_desktop_id_case_sensitive(self):
        self.desktop("Viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 1)  # viewer.desktop != Viewer.desktop


class TestExecChecks(Fixture):
    def test_broken_exec_absolute(self):
        self.desktop("viewer.desktop", exec_line="/nonexistent/viewer %f")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 1)
        self.assertEqual(len(self.findings(report, "broken-exec", "error")),
                         1)

    def test_tryexec_missing(self):
        self.desktop("viewer.desktop", extra="TryExec=/nonexistent/viewer\n")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 1)
        self.assertIn("TryExec",
                      self.findings(report, "broken-exec")[0]["message"])

    def test_quoted_exec_with_spaces_ok(self):
        bindir = os.path.join(self.home, "my apps")
        os.makedirs(bindir)
        prog = os.path.join(bindir, "viewer")
        self.write(prog, "#!/bin/sh\n")
        os.chmod(prog, 0o755)
        self.desktop("viewer.desktop", exec_line='"%s" %%f' % prog)
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0, report["findings"])

    def test_env_prefix_ok_and_missing(self):
        self.desktop("viewer.desktop",
                     exec_line="env FOO=bar BAZ=qux /bin/true %U")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0, report["findings"])
        self.desktop("viewer.desktop",
                     exec_line="env -i FOO=bar /nonexistent/viewer")
        report, code = self.run_tool()
        self.assertEqual(code, 1)

    def test_field_code_only_is_unverified_not_error(self):
        self.desktop("viewer.desktop", exec_line="%U")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(len(self.findings(report, "unverified-exec",
                                           "info")), 1)

    def test_bare_name_path_lookup(self):
        bindir = os.path.join(self.home, "bin")
        os.makedirs(bindir)
        prog = os.path.join(bindir, "myviewer")
        self.write(prog, "#!/bin/sh\n")
        os.chmod(prog, 0o755)
        self.desktop("viewer.desktop", exec_line="myviewer %f")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool(path=bindir)
        self.assertEqual(code, 0, report["findings"])
        report, code = self.run_tool(path="/nonexistent")
        self.assertEqual(code, 1)

    def test_shell_expansion_unverified(self):
        self.desktop("viewer.desktop", exec_line="$HOME/bin/viewer %f")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(len(self.findings(report, "unverified-exec")), 1)

    def test_mimetype_mismatch_warns(self):
        self.desktop("viewer.desktop", mime="text/plain;")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(len(self.findings(report, "mimetype-mismatch")),
                         1)


class TestPrecedence(Fixture):
    def test_desktop_specific_layer_wins(self):
        self.desktop("gnome-viewer.desktop")
        self.desktop("plain-viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=plain-viewer.desktop;\n")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=gnome-viewer.desktop;\n",
                      name="gnome-mimeapps.list")
        report, code = self.run_tool(query="application/pdf",
                                     desktop="GNOME")
        self.assertEqual(code, 0)
        self.assertEqual(report["resolution"]["effective_default"],
                         "gnome-viewer.desktop")
        self.assertEqual(len(self.findings(report, "shadowed-default",
                                           "info")), 1)

    def test_shadowed_default_names_both_files(self):
        self.desktop("a.desktop")
        self.desktop("b.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=a.desktop;\n")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=b.desktop;\n", where=self.etc_xdg)
        report, _ = self.run_tool()
        shadow = self.findings(report, "shadowed-default")
        self.assertEqual(len(shadow), 1)
        self.assertIn("etc-xdg", shadow[0]["message"])
        self.assertIn(os.path.join(".config", "mimeapps.list"),
                      shadow[0]["message"])

    def test_removed_higher_layer_blocks_lower_default(self):
        self.desktop("viewer.desktop")
        self.desktop("other.desktop")
        self.mimeapps("[Removed Associations]\n"
                      "application/pdf=viewer.desktop;\n")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;other.desktop;\n",
                      where=self.etc_xdg)
        report, code = self.run_tool(query="application/pdf")
        self.assertEqual(len(self.findings(report, "removed-association",
                                           "warn")), 1)
        # viewer removed from above, so other becomes effective.
        self.assertEqual(report["resolution"]["effective_default"],
                         "other.desktop")

    def test_legacy_layer_flagged_and_lowest(self):
        self.desktop("viewer.desktop")
        legacy_dir = os.path.join(self.home, ".local", "share",
                                  "applications")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n", where=legacy_dir)
        report, code = self.run_tool(query="application/pdf")
        self.assertEqual(len(self.findings(report, "legacy-layer", "info")),
                         1)
        self.assertEqual(report["resolution"]["effective_default"],
                         "viewer.desktop")

    def test_broken_user_shadow_of_working_system(self):
        self.desktop("viewer.desktop", exec_line="/nonexistent/viewer")
        self.desktop("viewer.desktop", where=self.sys_apps)
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(len(self.findings(report, "broken-shadow",
                                           "warn")), 1)
        self.assertEqual(code, 1)  # also broken-exec error

    def test_subdirectory_desktop_id_dash_form(self):
        kde_dir = os.path.join(self.sys_apps, "kde")
        self.desktop("org.kde.foo.desktop", where=kde_dir)
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=kde-org.kde.foo.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0, report["findings"])


class TestMalformed(Fixture):
    def test_malformed_lines_never_crash(self):
        self.desktop("viewer.desktop")
        self.mimeapps(
            "orphan line\n"
            "[Bogus Section]\n"
            "application/pdf=viewer.desktop;\n"
            "[Default Applications]\n"
            "no equals here\n"
            "application/pdf=viewer;\n"
            "text/plain=\n"
            "image/png=viewer.desktop\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        checks = {f["check"] for f in report["findings"]}
        self.assertIn("unknown-section", checks)
        self.assertIn("malformed", checks)
        self.assertIn("empty-list", checks)

    def test_bom_and_crlf(self):
        self.desktop("viewer.desktop")
        data = (b"\xef\xbb\xbf[Default Applications]\r\n"
                b"application/pdf=viewer.desktop;\r\n")
        self.mimeapps(data)
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(report["findings"], [])

    def test_huge_line_no_crash(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=" + "x" * 200000 + "\n")
        report, code = self.run_tool()
        self.assertIn(code, (0, 1))
        self.assertTrue(any("truncated" in f["message"]
                            for f in report["findings"]))

    def test_uppercase_mime_key_normalized_with_warn(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "Application/PDF=viewer.desktop;\n")
        report, code = self.run_tool(query="application/pdf")
        self.assertEqual(code, 0)
        self.assertEqual(report["resolution"]["effective_default"],
                         "viewer.desktop")
        self.assertTrue(self.findings(report, "malformed", "warn"))

    def test_broken_symlink_and_loop_desktop(self):
        os.symlink("/nonexistent/target.desktop",
                   os.path.join(self.apps, "broken.desktop"))
        loop = os.path.join(self.apps, "loop.desktop")
        os.symlink(loop, loop)
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(len(self.findings(report, "broken-symlink")), 2)

    def test_unreadable_mimeapps_exit_2(self):
        os.makedirs(os.path.join(self.config, "mimeapps.list"))
        report, code = self.run_tool()
        self.assertEqual(code, 2)
        self.assertTrue(self.findings(report, "unreadable", "error"))


class TestResolutionAndCli(Fixture):
    def test_scheme_query(self):
        self.desktop("browser.desktop",
                      mime="x-scheme-handler/https;x-scheme-handler/http;")
        self.mimeapps("[Default Applications]\n"
                      "x-scheme-handler/https=browser.desktop;\n")
        report, code = self.run_tool(query="https")
        self.assertEqual(code, 0)
        res = report["resolution"]
        self.assertEqual(res["mime"], "x-scheme-handler/https")
        self.assertEqual(res["effective_default"], "browser.desktop")
        self.assertTrue(any("effective default" in s for s in res["steps"]))

    def test_resolution_shows_missing_candidate(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=ghost.desktop;viewer.desktop;\n")
        report, code = self.run_tool(query="application/pdf")
        self.assertEqual(code, 1)  # ghost is intended first default
        res = report["resolution"]
        self.assertEqual(res["intended_default"], "ghost.desktop")
        self.assertEqual(res["effective_default"], "viewer.desktop")
        self.assertEqual(res["default_candidates"][0]["status"],
                         "NOT installed")

    def test_json_output_via_main(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = md.main(["--home", self.home, "--json",
                            "application/pdf"])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["tool"], "mimeapps-doctor")
        self.assertEqual(data["resolution"]["effective_default"],
                         "viewer.desktop")
        self.assertIn("summary", data)

    def test_usage_errors_exit_2(self):
        with self.assertRaises(SystemExit) as cm:
            with redirect_stdout(io.StringIO()):
                md.main(["--home", "/nonexistent-dir-xyz"])
        self.assertEqual(cm.exception.code, 2)
        with self.assertRaises(SystemExit) as cm:
            md.main(["--home", self.home, "not a mime!!"])
        self.assertEqual(cm.exception.code, 2)

    def test_subprocess_smoke(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "mimeapps_doctor.py")
        proc = subprocess.run([sys.executable, script, "--home", self.home,
                               "application/pdf"],
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("effective default: viewer.desktop", proc.stdout)

    def test_read_only_no_files_created(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        before = sorted(os.path.relpath(os.path.join(r, f), self.home)
                        for r, _, fs in os.walk(self.home) for f in fs)
        self.run_tool(query="application/pdf")
        after = sorted(os.path.relpath(os.path.join(r, f), self.home)
                       for r, _, fs in os.walk(self.home) for f in fs)
        self.assertEqual(before, after)


class TestRedTeam(Fixture):
    def test_fifo_desktop_does_not_hang(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo")
        os.mkfifo(os.path.join(self.apps, "fifo.desktop"))
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertTrue(self.findings(report, "unreadable-desktop", "warn"))

    def test_same_layer_removed_and_default_warns(self):
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n"
                      "[Removed Associations]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(len(self.findings(report, "removed-association",
                                           "warn")), 1)

    def test_oversized_mimeapps_warns_not_silent(self):
        self.desktop("viewer.desktop")
        filler = "# " + "x" * 100 + "\n"
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n"
                      + filler * 12000)
        report, code = self.run_tool()
        self.assertTrue(any("only the first part" in f["message"]
                            for f in report["findings"]))

    def test_exec_escaped_space_and_env_dashdash(self):
        self.desktop("viewer.desktop", exec_line="env -- /bin/true %f")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=viewer.desktop;\n")
        report, code = self.run_tool()
        self.assertEqual(code, 0, report["findings"])

    def test_mimeapps_symlink_loop_exit_2(self):
        loop = os.path.join(self.config, "mimeapps.list")
        os.symlink(loop, loop)
        report, code = self.run_tool()
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()


class TestHiddenDefault(Fixture):
    def test_hidden_default_falls_through(self):
        self.desktop("hidden.desktop", extra="Hidden=true\n")
        self.desktop("viewer.desktop")
        self.mimeapps("[Default Applications]\n"
                      "application/pdf=hidden.desktop;viewer.desktop;\n")
        report, code = self.run_tool(query="application/pdf")
        self.assertEqual(report["resolution"]["effective_default"],
                         "viewer.desktop")
        errs = self.findings(report, "hidden-default", "error")
        self.assertEqual(len(errs), 1)
        self.assertEqual(code, 1)
