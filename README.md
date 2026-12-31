# mimeapps-doctor

<!-- downloads:start -->
## ⬇️ التحميل | Download

- [mimeapps-doctor-0.1.0.tar.gz](https://github.com/owlsfiles-ai/mimeapps-doctor/releases/download/v0.1.0/mimeapps-doctor-0.1.0.tar.gz)
- [صفحة الإصدارات | All releases](https://github.com/owlsfiles-ai/mimeapps-doctor/releases)
<!-- downloads:end -->


**Version 0.1.1 (alpha).** Read-only audit explaining why files and URLs
open in the wrong app — or not at all — on Linux.

`mimeapps-doctor` walks the freedesktop `mimeapps.list` precedence chain
and the installed `.desktop` entries, and reports, with `file:line`
references and a fix hint for each finding:

- defaults/associations pointing at desktop IDs that are not installed,
- effective defaults whose `Exec`/`TryExec` program is missing,
- `[Removed Associations]` in a higher layer contradicting lower layers,
- defaults shadowed by a higher-precedence file,
- a broken user `.desktop` copy shadowing a working system one,
- malformed lines, unknown sections, empty lists, broken symlinks,
- the legacy `~/.local/share/applications/mimeapps.list` location.

It **never writes anything and never executes `Exec` lines**. It only
reads files, stats programs, and looks bare program names up on `PATH`.
Single file, Python 3 standard library only, Linux first.

## Why (and what already exists)

Honest prior art — this tool does not replace any of these:

- `xdg-mime query default …` / `gio mime …` answer **one type at a
  time** and do not explain *why* the answer is what it is, nor audit
  the rest of the configuration.
- GUI association managers (e.g. Mimic and the settings panels in
  GNOME/KDE/Xfce) **edit** associations; they are not whole-config
  auditors and do not run in CI or over SSH.
- `smfl` (Set Mime File Launcher) can clean broken entries, inside a
  larger interactive TUI that also edits.
- `desktop-file-validate` checks **single** `.desktop` files, not the
  association chain between them.

The niche here is narrow and specific: a **read-only precedence-chain
explanation plus a whole-config audit in one CLI pass**, with
CI-friendly exit codes and JSON. No uniqueness is claimed beyond that
combination.

## Usage

```sh
# Audit the current user's real XDG dirs
python3 mimeapps_doctor.py

# Why does PDF open in the wrong app? Print the resolution chain.
python3 mimeapps_doctor.py application/pdf

# Same for a URI scheme (https -> x-scheme-handler/https)
python3 mimeapps_doctor.py https

# Machine-readable
python3 mimeapps_doctor.py --json application/pdf

# Audit a support bundle / fake home (see below)
python3 mimeapps_doctor.py --home /path/to/bundle https

# Force desktop name(s) instead of $XDG_CURRENT_DESKTOP
python3 mimeapps_doctor.py --desktop gnome application/pdf
```

Example output (real run against a fixture home):

```
mimeapps-doctor 0.1.0 (read-only audit)
desktops: (none set)
mimeapps.list layers, highest precedence first:
  1. /tmp/md-demo/.config/mimeapps.list [exists] (user config)
  2. /tmp/md-demo/.local/share/applications/mimeapps.list [missing] (legacy user data location)
desktop entries: 1 installed, 0 shadowed

resolution chain for application/pdf:
  layer 1: /tmp/md-demo/.config/mimeapps.list (user config) default=['ghost-viewer.desktop', 'evince.desktop'] added=- removed=-
  layer 2: /tmp/md-demo/.local/share/applications/mimeapps.list (legacy user data location) -- not present
  default candidates in precedence order:
    candidate ghost-viewer.desktop [Default Applications, /tmp/md-demo/.config/mimeapps.list line 2]: NOT installed
    candidate evince.desktop [Default Applications, /tmp/md-demo/.config/mimeapps.list line 2]: installed (/tmp/md-demo/.local/share/applications/evince.desktop)
  added-association candidates in precedence order:
  effective default: evince.desktop

findings: 3 error(s), 0 warning(s), 0 info
ERROR [missing-default] /tmp/md-demo/.config/mimeapps.list:2: application/pdf default ghost-viewer.desktop is not installed; this is the effective first default, so opening application/pdf will fail or fall back unpredictably
  fix: Install the app, or point application/pdf at an installed desktop ID.
...
ERROR [broken-exec] /tmp/md-demo/.local/share/applications/evince.desktop:4: effective default evince.desktop (default for application/pdf) cannot launch: /usr/bin/evince does not exist
  fix: Fix the Exec/TryExec line, reinstall the app, or choose another default.
```

### Layers consulted (highest precedence first)

For each desktop in `$XDG_CURRENT_DESKTOP` (lowercased, in order):

1. `$XDG_CONFIG_HOME/<desktop>-mimeapps.list`
2. `$XDG_CONFIG_HOME/mimeapps.list`
3. `$XDG_CONFIG_DIRS/<desktop>-mimeapps.list` (each dir, in order)
4. `$XDG_CONFIG_DIRS/mimeapps.list` (each dir, in order)
5. `~/.local/share/applications/mimeapps.list` — legacy/low-precedence
   location, flagged when present.

Installed desktop entries come from `$XDG_DATA_HOME/applications` then
`$XDG_DATA_DIRS/applications`, recursively; the first file wins per
desktop ID (a subdirectory `kde/org.kde.foo.desktop` is the ID
`kde-org.kde.foo.desktop`), and shadowed duplicates are noted.

### `--home DIR` layout (tests / support bundles)

`DIR` is treated as `$HOME`: config is `DIR/.config`, user data is
`DIR/.local/share`. If present, `DIR/etc-xdg` is the system config dir
and `DIR/usr-share` is the system data dir (so system desktop entries
live in `DIR/usr-share/applications`). Nothing outside `DIR` is read
except program existence/`PATH` lookup for `Exec` checks (override with
`--path`).

## Checks

| Check | Severity | Meaning |
|---|---|---|
| `missing-default` | error | Effective first default is not installed |
| `missing-association` | warn | Other default/added association is not installed |
| `broken-exec` | error | Effective default's `Exec`/`TryExec` program is missing/not executable, or no `Exec` |
| `unverified-exec` | info | `Exec` could not be understood confidently (field-code-only, shell expansion, odd `env` options) — explicitly **not** counted as broken |
| `removed-association` | warn/info | Higher-layer (or same-file) removal contradicts a lower/same-file entry |
| `shadowed-default` | info | Lower-layer default shadowed by a higher-precedence file (both named) |
| `shadowed-desktop` | info | Duplicate desktop ID; first applications dir wins |
| `broken-shadow` | warn | Broken user `.desktop` shadows a working system one |
| `hidden-default` | warn | Effective default has `Hidden=true` |
| `mimetype-mismatch` | warn | Effective default's `MimeType=` does not declare the type |
| `legacy-layer` | info | Legacy `~/.local/share/applications/mimeapps.list` present |
| `malformed` / `unknown-section` / `empty-list` | warn | Unparsable lines, unknown sections, values without `.desktop`, empty lists, duplicate keys, oversized lines/files — never a crash |
| `broken-symlink` / `unreadable-desktop` / `malformed-desktop` | warn | Broken/looping symlink, unreadable or section-less `.desktop` file |
| `unreadable` | error | A `mimeapps.list` layer exists but cannot be read (exit 2) |

`Exec` parsing handles quoted programs with spaces, `env VAR=value …`
prefixes (including `-i`, `-u NAME`, `--`), leading `VAR=value`
assignments, and strips field codes (`%f`, `%U`, …). When unsure it
says *unverified* rather than inventing an error.

## Exit codes

- `0` — no error-level findings
- `1` — at least one error-level finding
- `2` — usage error, `--home` not a directory, or a `mimeapps.list`
  layer exists but is unreadable

## Limitations

- **Static parse only.** It does not ask GLib/GIO/KDE what they would
  actually launch; desktop environments may add their own layers or
  quirks (KDE and GNOME both have historical extras) that this tool
  does not model.
- The layer list follows the freedesktop config layers plus the legacy
  user-data location; the lower `$XDG_DATA_DIRS/applications/
  mimeapps.list` layers from the full spec are not consulted.
- Flatpak/Snap desktop entries are seen only if their applications
  dirs are on `$XDG_DATA_DIRS` (as they normally are in a desktop
  session, but often not over SSH/cron).
- `Exec` lines that delegate (`sh -c …`, `flatpak run …`,
  `env` with exotic options) are checked only as far as the first
  program; the inner command is not verified.
- Removal semantics are modelled as "a removal blocks associations in
  strictly lower layers"; same-file removal+default is flagged as
  unpredictable rather than guessed.
- It **does not edit anything** — no `--fix`. It tells you which line
  to change; you change it.

## Tests

```sh
python3 -m unittest -v   # 38 tests, temp dirs only, well under a second
```

## License

MIT — see [LICENSE](LICENSE).

## Disclosure

Developed by an AI agent (The Owl's Files) under human supervision; contributions generated with AI assistance and human-reviewed.

## Changelog

- 0.1.1: `Hidden=true` means 'treat as deleted' — the effective default now falls through to the next candidate instead of naming the hidden entry, a hidden intended default is an error, and the resolution chain says so.
