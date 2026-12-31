#!/usr/bin/env python3
"""mimeapps-doctor -- read-only audit of Linux MIME associations.

Explains why files/URLs open in the wrong app or not at all by walking
the freedesktop mimeapps.list precedence chain and the installed
.desktop entries.  It never writes anything and never executes Exec
lines; it only stats programs and looks them up on PATH.

Python 3 standard library only.  Version 0.1.0 (alpha).
"""

import argparse
import json
import os
import re
import shlex
import stat as stat_module
import shutil
import sys
from dataclasses import dataclass, field

VERSION = "0.1.1"

KNOWN_SECTIONS = ("Default Applications", "Added Associations",
                  "Removed Associations")
MAX_LINE = 65536          # longer lines are warned about and truncated
MAX_DESKTOP_BYTES = 1 << 20
FIELD_CODES = set("fFuUickvmndDNL")  # desktop-entry field codes (%f, %U, ...)
MIME_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


# ---------------------------------------------------------------- data model

@dataclass
class Finding:
    severity: str            # error | warn | info
    check: str
    message: str
    hint: str = ""
    path: str = ""
    line: int = 0

    def to_dict(self):
        d = {"severity": self.severity, "check": self.check,
             "message": self.message}
        if self.path:
            d["path"] = self.path
        if self.line:
            d["line"] = self.line
        if self.hint:
            d["hint"] = self.hint
        return d


@dataclass
class AssocEntry:
    """One key=value line in a mimeapps.list layer."""
    section: str
    mime: str
    ids: list                # valid-looking desktop IDs, in order
    line: int
    layer_index: int
    path: str


@dataclass
class Layer:
    path: str
    kind: str                # human label, e.g. "user config"
    exists: bool = False
    legacy: bool = False
    entries: list = field(default_factory=list)   # list[AssocEntry]

    def ids_for(self, section, mime):
        for e in self.entries:
            if e.section == section and e.mime == mime:
                return e
        return None


@dataclass
class DesktopEntry:
    desktop_id: str
    path: str
    source: str              # applications dir it came from
    is_user: bool
    name: str = ""
    exec_raw: str = ""
    exec_line: int = 0
    tryexec_raw: str = ""
    tryexec_line: int = 0
    mime_types: list = field(default_factory=list)
    hidden: bool = False
    entry_type: str = ""


# ------------------------------------------------------------ path discovery

def _xdg_dir(env, var, default):
    val = env.get(var, "")
    if val and os.path.isabs(val):
        return val
    return default


def _xdg_list(env, var, default):
    val = env.get(var, "")
    if not val:
        return list(default)
    return [p for p in val.split(":") if p and os.path.isabs(p)]


@dataclass
class Layout:
    config_home: str
    data_home: str
    config_dirs: list
    data_dirs: list
    desktops: list           # lowercased desktop names, in order


def resolve_layout(home_override, desktop_override, env):
    if home_override:
        home = os.path.abspath(home_override)
        config_home = os.path.join(home, ".config")
        data_home = os.path.join(home, ".local", "share")
        etc_xdg = os.path.join(home, "etc-xdg")
        usr_share = os.path.join(home, "usr-share")
        config_dirs = [etc_xdg] if os.path.isdir(etc_xdg) else []
        data_dirs = [usr_share] if os.path.isdir(usr_share) else []
    else:
        home = env.get("HOME") or os.path.expanduser("~")
        config_home = _xdg_dir(env, "XDG_CONFIG_HOME",
                               os.path.join(home, ".config"))
        data_home = _xdg_dir(env, "XDG_DATA_HOME",
                             os.path.join(home, ".local", "share"))
        config_dirs = _xdg_list(env, "XDG_CONFIG_DIRS", ["/etc/xdg"])
        data_dirs = _xdg_list(env, "XDG_DATA_DIRS",
                              ["/usr/local/share", "/usr/share"])
    if desktop_override:
        raw = desktop_override.replace(",", ":")
    else:
        raw = env.get("XDG_CURRENT_DESKTOP", "")
    desktops = []
    for name in raw.split(":"):
        name = name.strip().lower()
        if name and name not in desktops:
            desktops.append(name)
    return Layout(config_home, data_home, config_dirs, data_dirs, desktops)


def layer_paths(layout):
    """mimeapps.list layers, highest precedence first (freedesktop order)."""
    layers = []
    for d in layout.desktops:
        layers.append(Layer(os.path.join(layout.config_home,
                                         d + "-mimeapps.list"),
                            "user config, desktop-specific (%s)" % d))
    layers.append(Layer(os.path.join(layout.config_home, "mimeapps.list"),
                        "user config"))
    for cd in layout.config_dirs:
        for d in layout.desktops:
            layers.append(Layer(os.path.join(cd, d + "-mimeapps.list"),
                                "system config, desktop-specific (%s)" % d))
    for cd in layout.config_dirs:
        layers.append(Layer(os.path.join(cd, "mimeapps.list"),
                            "system config"))
    legacy = os.path.join(layout.data_home, "applications", "mimeapps.list")
    layers.append(Layer(legacy, "legacy user data location", legacy=True))
    return layers


# ------------------------------------------------------------------- parsing

def _read_lines(path):
    """Return (lines, error, truncated).  BOM- and CRLF-tolerant, never
    raises, and never blocks on a FIFO/device pretending to be a file."""
    try:
        mode = os.stat(path).st_mode
    except OSError as exc:
        return None, str(exc), False
    if stat_module.S_ISFIFO(mode) or stat_module.S_ISSOCK(mode):
        return None, "not a regular file (FIFO/socket); refusing to read", \
            False
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_DESKTOP_BYTES + 1)
    except OSError as exc:
        return None, str(exc), False
    truncated = len(raw) > MAX_DESKTOP_BYTES
    text = raw[:MAX_DESKTOP_BYTES].decode("utf-8-sig", errors="replace")
    return text.splitlines(), None, truncated


def parse_mimeapps(layer, index, findings):
    """Parse one mimeapps.list layer in place.  Returns error string or None
    if the file exists but cannot be read."""
    if not os.path.lexists(layer.path):
        return None
    layer.exists = True
    lines, err, truncated = _read_lines(layer.path)
    if lines is None:
        return err
    if truncated:
        findings.append(Finding(
            "warn", "malformed",
            "file is larger than %d bytes; only the first part was parsed"
            % MAX_DESKTOP_BYTES,
            "A mimeapps.list this large is almost certainly corrupt.",
            layer.path))
    section = None
    seen_keys = {}           # (section, mime) -> line, for duplicate warning
    for lineno, raw_line in enumerate(lines, 1):
        line = raw_line
        if len(line) > MAX_LINE:
            findings.append(Finding(
                "warn", "malformed",
                "line is %d characters; truncated for parsing" % len(line),
                "Split or remove the oversized line.", layer.path, lineno))
            line = line[:MAX_LINE]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            if section not in KNOWN_SECTIONS:
                findings.append(Finding(
                    "warn", "unknown-section",
                    "unknown section [%s]; its lines are ignored "
                    "(section names are case-sensitive)" % section,
                    "Known sections: %s." % ", ".join(
                        "[%s]" % s for s in KNOWN_SECTIONS),
                    layer.path, lineno))
            continue
        if section is None:
            findings.append(Finding(
                "warn", "malformed",
                "line outside any section: %r" % stripped[:80],
                "Move it under [Default Applications], "
                "[Added Associations] or [Removed Associations].",
                layer.path, lineno))
            continue
        if section not in KNOWN_SECTIONS:
            continue
        if "=" not in stripped:
            findings.append(Finding(
                "warn", "malformed",
                "line without '=': %r" % stripped[:80],
                "Expected the form  mime/type=app.desktop;",
                layer.path, lineno))
            continue
        key, _, value = stripped.partition("=")
        key = key.strip()
        value = value.strip()
        mime = key.lower()
        if key != mime:
            findings.append(Finding(
                "warn", "malformed",
                "MIME type %r is not lowercase; treated as %r "
                "(resolvers may not match the mixed-case form)"
                % (key, mime),
                "Lowercase the MIME type.", layer.path, lineno))
        if not MIME_RE.match(mime):
            findings.append(Finding(
                "warn", "malformed",
                "key %r does not look like a MIME type or "
                "x-scheme-handler/<scheme>" % key,
                "Check for a typo in the key.", layer.path, lineno))
            continue
        ids = []
        if not value:
            findings.append(Finding(
                "warn", "empty-list",
                "%s has an empty association list" % mime,
                "Remove the line or add a desktop ID.",
                layer.path, lineno))
        for part in value.split(";"):
            part = part.strip()
            if not part:
                continue
            if not part.endswith(".desktop"):
                findings.append(Finding(
                    "warn", "malformed",
                    "value %r for %s does not end in .desktop; ignored"
                    % (part, mime),
                    "Use the desktop file name, e.g. org.example.App.desktop.",
                    layer.path, lineno))
                continue
            if part in ids:
                findings.append(Finding(
                    "info", "malformed",
                    "duplicate %s in the list for %s" % (part, mime),
                    "", layer.path, lineno))
                continue
            ids.append(part)
        dup_key = (section, mime)
        if dup_key in seen_keys:
            findings.append(Finding(
                "warn", "malformed",
                "duplicate key %s in [%s] (first on line %d); "
                "this tool uses the last occurrence"
                % (mime, section, seen_keys[dup_key]),
                "Merge the two lines into one.", layer.path, lineno))
            layer.entries = [e for e in layer.entries
                             if not (e.section == section and e.mime == mime)]
        seen_keys[dup_key] = lineno
        layer.entries.append(AssocEntry(section, mime, ids, lineno,
                                        index, layer.path))
    return None


def parse_desktop_file(path, desktop_id, source, is_user, findings):
    lines, err, truncated = _read_lines(path)
    if truncated:
        findings.append(Finding(
            "warn", "malformed-desktop",
            "file is larger than %d bytes; only the first part was parsed"
            % MAX_DESKTOP_BYTES, "", path))
    if lines is None:
        findings.append(Finding(
            "warn", "unreadable-desktop",
            "desktop file cannot be read (%s); treated as not installed"
            % err, "Fix permissions or remove the file.", path))
        return None
    entry = DesktopEntry(desktop_id, path, source, is_user)
    in_entry = False
    saw_entry = False
    for lineno, raw_line in enumerate(lines, 1):
        line = raw_line[:MAX_LINE].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_entry = (line[1:-1].strip() == "Desktop Entry")
            saw_entry = saw_entry or in_entry
            continue
        if not in_entry or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if key == "Exec" and not entry.exec_raw:
            entry.exec_raw, entry.exec_line = value, lineno
        elif key == "TryExec" and not entry.tryexec_raw:
            entry.tryexec_raw, entry.tryexec_line = value, lineno
        elif key == "MimeType" and not entry.mime_types:
            entry.mime_types = [m.strip().lower()
                                for m in value.split(";") if m.strip()]
        elif key == "Name" and not entry.name:
            entry.name = value
        elif key == "Type" and not entry.entry_type:
            entry.entry_type = value
        elif key == "Hidden":
            entry.hidden = value.lower() == "true"
    if not saw_entry:
        findings.append(Finding(
            "warn", "malformed-desktop",
            "no [Desktop Entry] section; treated as not installed",
            "Fix or remove the file.", path))
        return None
    return entry


def scan_desktop_entries(layout, findings):
    """Return (installed dict id->entry, shadowed list[entry]).

    First applications dir wins per desktop ID; a desktop ID is the path
    relative to the applications dir with '/' replaced by '-'.
    """
    installed = {}
    shadowed = []
    app_dirs = [(os.path.join(layout.data_home, "applications"), True)]
    app_dirs += [(os.path.join(d, "applications"), False)
                 for d in layout.data_dirs]
    for app_dir, is_user in app_dirs:
        if not os.path.isdir(app_dir):
            continue
        found = []
        for root, dirs, files in os.walk(app_dir):  # no followlinks: no loops
            dirs.sort()
            for name in sorted(files):
                if name.endswith(".desktop"):
                    found.append(os.path.join(root, name))
        for path in found:
            rel = os.path.relpath(path, app_dir)
            desktop_id = rel.replace(os.sep, "-")
            if os.path.islink(path) and not os.path.exists(path):
                findings.append(Finding(
                    "warn", "broken-symlink",
                    "broken symlink (target missing or a loop); "
                    "%s is not usable from here" % desktop_id,
                    "Remove the symlink or point it at a real file.", path))
                continue
            entry = parse_desktop_file(path, desktop_id, app_dir,
                                       is_user, findings)
            if entry is None:
                continue
            if desktop_id in installed:
                shadowed.append(entry)
                findings.append(Finding(
                    "info", "shadowed-desktop",
                    "%s is shadowed by %s (first applications dir wins)"
                    % (path, installed[desktop_id].path),
                    "", path))
            else:
                installed[desktop_id] = entry
    return installed, shadowed


# ------------------------------------------------------------- Exec checking

def _strip_field_codes(token):
    out = []
    i = 0
    while i < len(token):
        if token[i] == "%" and i + 1 < len(token):
            nxt = token[i + 1]
            if nxt == "%":
                out.append("%")
                i += 2
                continue
            if nxt in FIELD_CODES:
                i += 2
                continue
        out.append(token[i])
        i += 1
    return "".join(out)


def exec_program(exec_raw):
    """Extract the program from an Exec line without running it.

    Returns (program, problem).  program is None when the line cannot be
    understood confidently -- callers must say 'unverified', not 'missing'.
    """
    try:
        tokens = shlex.split(exec_raw, posix=True)
    except ValueError:
        return None, "unbalanced quoting"
    tokens = [t for t in tokens]
    if not tokens:
        return None, "empty Exec"
    i = 0
    # Leading VAR=value assignments (not in the spec, but seen in the wild).
    while i < len(tokens) and ASSIGN_RE.match(tokens[i]) \
            and "/" not in tokens[i].split("=", 1)[0]:
        i += 1
    if i < len(tokens) and os.path.basename(tokens[i]) == "env":
        i += 1
        while i < len(tokens):
            tok = tokens[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-i", "--ignore-environment", "-0", "--null"):
                i += 1
            elif tok in ("-u", "--unset"):
                i += 2
            elif tok.startswith("--unset=") or \
                    (tok.startswith("-u") and len(tok) > 2):
                i += 1
            elif ASSIGN_RE.match(tok):
                i += 1
            elif tok.startswith("-"):
                return None, "unrecognised env option %r" % tok
            else:
                break
    if i >= len(tokens):
        return None, "no program after env/assignments"
    program = _strip_field_codes(tokens[i])
    if not program:
        return None, "Exec starts with a field code only"
    if any(c in program for c in "$`*?[]") or program.startswith("~"):
        return None, "program %r needs shell expansion" % program
    return program, ""


def program_status(program, path_env):
    """(status, detail): status is ok | missing | unverified."""
    if "/" in program:
        if not os.path.isabs(program):
            return "unverified", "relative path %r" % program
        if os.path.isfile(program) and os.access(program, os.X_OK):
            return "ok", program
        if os.path.exists(program):
            return "missing", "%s exists but is not an executable file" \
                % program
        return "missing", "%s does not exist" % program
    found = shutil.which(program, path=path_env)
    if found:
        return "ok", found
    return "missing", "%r not found on PATH" % program


def entry_program_status(entry, path_env):
    """Check TryExec (if present) and Exec.  Returns (status, detail, line).

    status: ok | missing | unverified | no-exec
    """
    if entry.tryexec_raw:
        prog, problem = exec_program(entry.tryexec_raw)
        if prog is None:
            return "unverified", "TryExec unverified: %s" % problem, \
                entry.tryexec_line
        status, detail = program_status(prog, path_env)
        if status != "ok":
            return status, "TryExec: %s" % detail, entry.tryexec_line
    if not entry.exec_raw:
        if entry.entry_type and entry.entry_type != "Application":
            return "unverified", "Type=%s has no Exec" % entry.entry_type, 0
        return "no-exec", "no Exec line", 0
    prog, problem = exec_program(entry.exec_raw)
    if prog is None:
        return "unverified", "Exec unverified: %s" % problem, entry.exec_line
    status, detail = program_status(prog, path_env)
    return status, detail, entry.exec_line


# --------------------------------------------------------------------- audit

@dataclass
class Candidate:
    desktop_id: str
    section: str
    layer_index: int
    path: str
    line: int
    removed_by: object = None    # AssocEntry of a higher-layer removal


def collect_candidates(layers, mime, section):
    """Ordered candidates for one section, with higher-layer removals."""
    removals = []
    for layer in layers:
        e = layer.ids_for("Removed Associations", mime)
        if e:
            removals.append(e)
    out = []
    for idx, layer in enumerate(layers):
        e = layer.ids_for(section, mime)
        if not e:
            continue
        for did in e.ids:
            removed_by = None
            for r in removals:
                if r.layer_index < idx and did in r.ids:
                    removed_by = r
                    break
            out.append(Candidate(did, section, idx, layer.path, e.line,
                                 removed_by))
    return out


def effective_default(layers, mime, installed):
    """(intended Candidate|None, installed Candidate|None).

    Intended = first non-removed default candidate in precedence order.
    Installed = first non-removed default candidate that is installed
    (what a spec-following resolver can actually launch)."""
    intended = None
    chosen = None
    for cand in collect_candidates(layers, mime, "Default Applications"):
        if cand.removed_by is not None:
            continue
        if intended is None:
            intended = cand
        entry = installed.get(cand.desktop_id)
        if entry is not None and not entry.hidden:
            chosen = cand
            break
    return intended, chosen


def audit(layout, layers, installed, shadowed, findings, path_env):
    mimes = []
    for layer in layers:
        for e in layer.entries:
            if e.mime not in mimes:
                mimes.append(e.mime)

    # Legacy layer present.
    for layer in layers:
        if layer.legacy and layer.exists:
            findings.append(Finding(
                "info", "legacy-layer",
                "associations also live in the legacy location %s; every "
                "config layer above shadows it, and some resolvers "
                "ignore it entirely" % layer.path,
                "Move anything still wanted into %s and delete the "
                "legacy file." % os.path.join(layout.config_home,
                                              "mimeapps.list"),
                layer.path))

    # Check 1: associations pointing at desktop IDs that are not installed.
    for mime in mimes:
        intended, _ = effective_default(layers, mime, installed)
        for layer in layers:
            for section in ("Default Applications", "Added Associations"):
                e = layer.ids_for(section, mime)
                if not e:
                    continue
                for did in e.ids:
                    if did in installed:
                        continue
                    is_effective = (
                        section == "Default Applications" and intended
                        and intended.desktop_id == did
                        and intended.layer_index == layer_index_of(layers,
                                                                   layer)
                        and intended.line == e.line)
                    if is_effective:
                        findings.append(Finding(
                            "error", "missing-default",
                            "%s default %s is not installed; this is the "
                            "effective first default, so opening %s will "
                            "fail or fall back unpredictably"
                            % (mime, did, mime),
                            "Install the app, or point %s at an installed "
                            "desktop ID." % mime, e.path, e.line))
                    else:
                        findings.append(Finding(
                            "warn", "missing-association",
                            "%s association %s (%s) is not installed"
                            % (mime, did, section),
                            "Install the app or remove the stale entry.",
                            e.path, e.line))

    # Check 2 (+ Hidden / MimeType mismatch): effective defaults that
    # cannot launch.  Deduplicated per desktop entry.
    by_entry = {}
    for mime in mimes:
        intended, chosen = effective_default(layers, mime, installed)
        if intended is not None:
            entry = installed.get(intended.desktop_id)
            if entry is not None and entry.hidden:
                findings.append(Finding(
                    "error", "hidden-default",
                    "%s default %s has Hidden=true, which means "
                    "'treat as deleted'; resolvers skip it%s"
                    % (mime, intended.desktop_id,
                       (" and fall through to %s" % chosen.desktop_id)
                       if chosen else " and no other default resolves"),
                    "Remove Hidden=true, delete the masking user copy, "
                    "or choose another default.", entry.path))
        if chosen:
            by_entry.setdefault(chosen.desktop_id, []).append(mime)
    for did, types in sorted(by_entry.items()):
        entry = installed[did]
        status, detail, line = entry_program_status(entry, path_env)
        where = "%s (default for %s%s)" % (
            did, ", ".join(types[:3]),
            ", +%d more" % (len(types) - 3) if len(types) > 3 else "")
        if status == "missing":
            findings.append(Finding(
                "error", "broken-exec",
                "effective default %s cannot launch: %s" % (where, detail),
                "Fix the Exec/TryExec line, reinstall the app, or choose "
                "another default.", entry.path, line))
        elif status == "no-exec":
            findings.append(Finding(
                "error", "broken-exec",
                "effective default %s has %s" % (where, detail),
                "Add an Exec line or choose another default.", entry.path))
        elif status == "unverified":
            findings.append(Finding(
                "info", "unverified-exec",
                "effective default %s: %s (not counted as broken)"
                % (where, detail),
                "Check the Exec line by hand.", entry.path, line))
        for mime in types:
            if entry.mime_types and mime not in entry.mime_types:
                findings.append(Finding(
                    "warn", "mimetype-mismatch",
                    "%s is the default for %s but its MimeType= line does "
                    "not declare it; some resolvers will skip it"
                    % (did, mime),
                    "Add %s to MimeType= in %s, or pick a default that "
                    "declares it." % (mime, entry.path), entry.path))

    # Check 3: removal in a higher layer vs lower-layer association.
    for mime in mimes:
        for layer in layers:
            rem = layer.ids_for("Removed Associations", mime)
            if not rem:
                continue
            for did in rem.ids:
                for section in ("Default Applications",
                                "Added Associations"):
                    e = layer.ids_for(section, mime)
                    if e and did in e.ids:
                        findings.append(Finding(
                            "warn", "removed-association",
                            "%s is both removed for %s and listed under "
                            "[%s] in the same file %s (lines %d and %d); "
                            "resolvers disagree on same-file precedence, "
                            "so behaviour is unpredictable"
                            % (did, mime, section, layer.path,
                               rem.line, e.line),
                            "Keep only one of the two entries.",
                            e.path, e.line))
                for lower in layers[layer_index_of(layers, layer) + 1:]:
                    for section in ("Default Applications",
                                    "Added Associations"):
                        e = lower.ids_for(section, mime)
                        if e and did in e.ids:
                            sev = "warn" if section == \
                                "Default Applications" else "info"
                            findings.append(Finding(
                                sev, "removed-association",
                                "%s is removed for %s in %s (line %d) but "
                                "a lower layer still lists it under [%s] "
                                "in %s (line %d); the removal wins for "
                                "association purposes, and spec-following "
                                "resolvers will not use the lower entry "
                                "while the removal stands"
                                % (did, mime, rem.path, rem.line, section,
                                   e.path, e.line),
                                "Remove the lower entry, or remove the "
                                "[Removed Associations] line if the app "
                                "should handle %s again." % mime,
                                e.path, e.line))

    # Check 4: shadowed defaults in lower layers.
    for mime in mimes:
        defining = [l for l in layers
                    if l.ids_for("Default Applications", mime)]
        if len(defining) < 2:
            continue
        top = defining[0]
        top_entry = top.ids_for("Default Applications", mime)
        for lower in defining[1:]:
            e = lower.ids_for("Default Applications", mime)
            findings.append(Finding(
                "info", "shadowed-default",
                "default for %s in %s (line %d: %s) is shadowed by the "
                "higher-precedence default in %s (line %d: %s); it only "
                "matters if the higher entry is removed or cannot "
                "resolve" % (mime, e.path, e.line, ";".join(e.ids),
                             top_entry.path, top_entry.line,
                             ";".join(top_entry.ids)),
                "", e.path, e.line))

    # Check 5: user desktop entry shadowing a working system one, broken.
    for entry in shadowed:
        winner = installed.get(entry.desktop_id)
        if not winner or not winner.is_user or entry.is_user:
            continue
        w_status, w_detail, w_line = entry_program_status(winner, path_env)
        s_status, _, _ = entry_program_status(entry, path_env)
        if w_status in ("missing", "no-exec") and s_status == "ok":
            findings.append(Finding(
                "warn", "broken-shadow",
                "user copy %s shadows the working system entry %s but "
                "cannot launch (%s); deleting the user copy would "
                "restore the system app"
                % (winner.path, entry.path, w_detail),
                "Fix %s or delete it." % winner.path,
                winner.path, w_line))


def layer_index_of(layers, layer):
    for i, candidate in enumerate(layers):
        if candidate is layer:
            return i
    return -1


# ---------------------------------------------------------------- resolution

def resolution_chain(layers, installed, mime):
    """Structured + human-readable resolution chain for one type."""
    steps = []
    layer_info = []
    for idx, layer in enumerate(layers):
        info = {"path": layer.path, "kind": layer.kind,
                "exists": layer.exists}
        for section, key in (("Default Applications", "default"),
                             ("Added Associations", "added"),
                             ("Removed Associations", "removed")):
            e = layer.ids_for(section, mime)
            info[key] = list(e.ids) if e else []
        layer_info.append(info)
        if layer.exists:
            steps.append("layer %d: %s (%s) default=%s added=%s removed=%s"
                         % (idx + 1, layer.path, layer.kind,
                            info["default"] or "-",
                            info["added"] or "-",
                            info["removed"] or "-"))
        else:
            steps.append("layer %d: %s (%s) -- not present"
                         % (idx + 1, layer.path, layer.kind))

    def describe(cands):
        out = []
        for c in cands:
            if c.removed_by is not None:
                status = "removed by %s line %d" % (c.removed_by.path,
                                                    c.removed_by.line)
            elif c.desktop_id in installed and \
                    installed[c.desktop_id].hidden:
                status = "Hidden=true, treated as deleted (%s)" \
                    % installed[c.desktop_id].path
            elif c.desktop_id in installed:
                status = "installed (%s)" % installed[c.desktop_id].path
            else:
                status = "NOT installed"
            out.append({"desktop_id": c.desktop_id, "section": c.section,
                        "path": c.path, "line": c.line, "status": status})
            steps.append("  candidate %s [%s, %s line %d]: %s"
                         % (c.desktop_id, c.section, c.path, c.line, status))
        return out

    steps.append("default candidates in precedence order:")
    default_cands = describe(
        collect_candidates(layers, mime, "Default Applications"))
    steps.append("added-association candidates in precedence order:")
    added_cands = describe(
        collect_candidates(layers, mime, "Added Associations"))

    intended, chosen = effective_default(layers, mime, installed)
    declaring = sorted(did for did, e in installed.items()
                       if mime in e.mime_types)
    if chosen:
        final = chosen.desktop_id
        steps.append("effective default: %s" % final)
    elif intended:
        final = None
        steps.append("effective default: none -- intended default %s "
                     "is not installed or is Hidden" % intended.desktop_id)
    else:
        final = None
        steps.append("effective default: none configured")
        if declaring:
            steps.append("installed apps declaring %s in MimeType= "
                         "(a resolver may pick one of these): %s"
                         % (mime, ", ".join(declaring)))
    return {"mime": mime, "layers": layer_info,
            "default_candidates": default_cands,
            "added_candidates": added_cands,
            "effective_default": final,
            "intended_default": intended.desktop_id if intended else None,
            "declaring_apps": declaring,
            "steps": steps}


# ----------------------------------------------------------------------- CLI

def normalize_query(query):
    """Return a MIME type string, or None if the query is neither a MIME
    type nor a URI scheme."""
    q = query.strip()
    if MIME_RE.match(q):
        return q.lower()
    if SCHEME_RE.match(q):
        return "x-scheme-handler/" + q.lower()
    return None


def run(home_override=None, desktop_override="", path_override=None,
        query=None, env=None):
    """Run the audit.  Returns (report_dict, exit_code)."""
    env = os.environ if env is None else env
    layout = resolve_layout(home_override, desktop_override, env)
    layers = layer_paths(layout)
    findings = []
    unreadable = []
    for idx, layer in enumerate(layers):
        err = parse_mimeapps(layer, idx, findings)
        if err:
            unreadable.append((layer.path, err))
            findings.append(Finding(
                "error", "unreadable",
                "cannot read %s: %s" % (layer.path, err),
                "Fix permissions so the file can be read.", layer.path))
    installed, shadowed = scan_desktop_entries(layout, findings)
    path_env = path_override if path_override is not None \
        else env.get("PATH", os.defpath)
    audit(layout, layers, installed, shadowed, findings, path_env)

    order = {"error": 0, "warn": 1, "info": 2}
    findings.sort(key=lambda f: (order[f.severity], f.path, f.line,
                                 f.check))
    counts = {sev: sum(1 for f in findings if f.severity == sev)
              for sev in order}
    report = {
        "tool": "mimeapps-doctor",
        "version": VERSION,
        "read_only": True,
        "desktops": layout.desktops,
        "layers": [{"path": l.path, "kind": l.kind, "exists": l.exists,
                    "legacy": l.legacy} for l in layers],
        "desktop_entries": {"installed": len(installed),
                            "shadowed": len(shadowed)},
        "findings": [f.to_dict() for f in findings],
        "summary": {"errors": counts["error"], "warnings": counts["warn"],
                    "info": counts["info"]},
        "resolution": None,
    }
    if query:
        mime = normalize_query(query)
        report["resolution"] = resolution_chain(layers, installed, mime)
    if unreadable:
        code = 2
    elif counts["error"]:
        code = 1
    else:
        code = 0
    return report, code


def print_human(report):
    print("mimeapps-doctor %s (read-only audit)" % report["version"])
    print("desktops: %s" % (", ".join(report["desktops"]) or "(none set)"))
    print("mimeapps.list layers, highest precedence first:")
    for i, layer in enumerate(report["layers"], 1):
        print("  %d. %s [%s] (%s)" % (
            i, layer["path"], "exists" if layer["exists"] else "missing",
            layer["kind"]))
    de = report["desktop_entries"]
    print("desktop entries: %d installed, %d shadowed"
          % (de["installed"], de["shadowed"]))
    if report["resolution"]:
        print("\nresolution chain for %s:" % report["resolution"]["mime"])
        for step in report["resolution"]["steps"]:
            print("  " + step)
    s = report["summary"]
    print("\nfindings: %d error(s), %d warning(s), %d info"
          % (s["errors"], s["warnings"], s["info"]))
    for f in report["findings"]:
        where = ""
        if f.get("path"):
            where = " %s" % f["path"]
            if f.get("line"):
                where += ":%d" % f["line"]
        print("%s [%s]%s: %s" % (f["severity"].upper(), f["check"],
                                 where, f["message"]))
        if f.get("hint"):
            print("  fix: %s" % f["hint"])
    if not report["findings"]:
        print("no findings: associations look consistent")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mimeapps-doctor",
        description="Read-only audit of Linux MIME associations: why "
                    "files/URLs open in the wrong app or not at all. "
                    "Never writes anything, never runs Exec lines.")
    parser.add_argument("query", nargs="?", metavar="MIME-or-SCHEME",
                        help="e.g. application/pdf or https -- print the "
                             "resolution chain for that type")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--home", metavar="DIR",
                        help="audit a fake home: DIR/.config and "
                             "DIR/.local/share, plus DIR/etc-xdg and "
                             "DIR/usr-share as system dirs if present")
    parser.add_argument("--desktop", metavar="NAME",
                        help="desktop name(s), comma/colon separated "
                             "(default: $XDG_CURRENT_DESKTOP)")
    parser.add_argument("--path", metavar="PATH",
                        help="PATH used for Exec program lookup "
                             "(default: $PATH)")
    parser.add_argument("--version", action="version",
                        version="mimeapps-doctor " + VERSION)
    args = parser.parse_args(argv)
    if args.home and not os.path.isdir(args.home):
        parser.error("--home %s is not a directory" % args.home)
    if args.query and normalize_query(args.query) is None:
        parser.error("%r is neither a MIME type (application/pdf) nor a "
                     "URI scheme (https)" % args.query)
    report, code = run(home_override=args.home,
                       desktop_override=args.desktop or "",
                       path_override=args.path, query=args.query)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print_human(report)
    return code


if __name__ == "__main__":
    sys.exit(main())
