# Threatray Binary Ninja Plugin

This plugin integrates Threatray functionality directly into Binary Ninja. It is a
port of the [Threatray IDA Pro plugin](https://github.com/threatray/plugin-ida);
the platform-independent layers (Threatray API client, domain models, application
services, table controllers) are shared, while the disassembler integration and UI
are reimplemented against the Binary Ninja and PySide6 APIs.

## Features

- **Attribute Functions**: Identify which malware families or libraries functions belong to.
  Functions are annotated with Threatray's verdict in their name and comment, and highlighted with color.
- **Find Function Clusters**: Discover shared functions across binaries and see how often they occur within the sample set.
- **Retrohunt Functions**: Find malware and goodware samples containing functions similar to your selected function(s).

Make sure the file you've opened in Binary Ninja has already been analyzed by Threatray.

## Installation

1. Install via the Binary Ninja plugin manager (recommended), or clone/copy this
   repository into your user plugins directory:
   - macOS: `~/Library/Application Support/Binary Ninja/plugins/`
   - Linux: `~/.binaryninja/plugins/`
   - Windows: `%APPDATA%\Binary Ninja\plugins\`
2. This plugin depends on the `requests` package, which is **not** bundled with
   Binary Ninja's Python. The plugin manager installs `requirements.txt`
   automatically; otherwise install it with Binary Ninja's interpreter
   (`Settings > Python Interpreter`), e.g. `python3 -m pip install -r requirements.txt`.
3. On first use you will be prompted for the **realm** and **API key**. These can be
   changed later via `Plugins > Threatray > Settings...`. See
   https://docs.threatray.com/reference/authentication for how to obtain the API key.

## How to use it

The features are available from Binary Ninja's `Plugins` menu and the right-click
`Plugins` submenu:

- **Plugins > Threatray > Attribute Functions** — runs over the whole file.
- **Plugins > Threatray > Find Function Clusters** — runs over the whole file.
- **Plugins > Threatray > Retrohunt Function** — right-click inside a function.
- **Plugins > Threatray > Settings...** — configure realm and API key.

Each feature runs as a background task (progress is shown in the status bar). Results
open in a dockable result pane with sortable/filterable tables.

### General tips

- Result views can be exported to CSV via the right-click context menu.
- Copy selected entries with `Ctrl+C` or via the context menu.
- Some result entries contain links, which can be copied or opened via the context menu.

### Attribute Functions

Identifies which malware families or libraries functions belong to. It annotates each
function's name, adds a comment, and highlights it with color based on Threatray's verdict.

- Double-clicking the `Address` column jumps to the function.
- Double-clicking the `Reference Malware File` column opens the analysis in Threatray.
- You can launch a `Retrohunt Functions` query from the context menu on one or more selected rows.

### Find Function Clusters

Finds shared functions across binaries and shows how often they occur in the sample set.
It always includes the currently open file, plus up to 10 additional files (which must
also have been analyzed by Threatray). By default benign code is excluded; this can be
enabled in the settings.

- Double-click a `Query Function Address` to jump to the function.
- You can run `Retrohunt Functions` from the context menu on selected rows.

### Retrohunt Functions

Finds malware and goodware samples with functions similar to your selected function(s).
Right-click a function in the disassembly to start a retrohunt, or launch it from the
context menu of the other result tables (which support multi-row selection). When
multiple functions are involved you can set a threshold for how many must match.

- Double-click an `Analysis Id` to open the analysis in Threatray.
- Double-click a `File Hash` to search for the file in Threatray.
- You can run `Find Function Clusters` from the context menu on one or more selected file hashes.

## Differences from the IDA plugin (no direct Binary Ninja equivalent)

The IDA plugin relies on a few capabilities that Binary Ninja does not expose
identically. These are approximated as follows (also noted in the code):

1. **Function coloring** — Binary Ninja has no whole-function background color, so a
   function is highlighted by highlighting all of its basic blocks; cross-reference
   sources are highlighted at the instruction level.
2. **Multi-selecting functions from a list** — Binary Ninja's right-click context
   provides a single function. Whole-file features (Attribute, Cluster) need no
   selection; Retrohunt operates on the current function, and multi-function queries
   are driven from selections within the plugin's own result tables.
3. **Function comments** — Binary Ninja has a single function comment; IDA's
   repeatable/non-repeatable distinction does not apply.
4. **.NET detection** — Binary Ninja exposes no file-type-name string, so .NET binaries
   are detected heuristically from the platform/view type.
5. **Wait box** — the IDA modal wait box is replaced by a non-modal background task with
   status-bar progress.
6. **`requests`** — not bundled with Binary Ninja; declared in `requirements.txt`.

## Architecture

```
threatray_binja/
├── __init__.py        # plugin entry: registers PluginCommands
├── constants.py  logger.py
├── domain/            # pure data models (shared with the IDA plugin)
├── api/               # Threatray REST client, response converters, settings store (shared)
├── services/          # application services + UI-facade interfaces + mediator (shared)
├── disassembler/      # DisassemblerApi interface + BinjaApiImpl (Binary Ninja-specific)
└── ui/                # PySide6 views, dialogs, controllers, facades, background dispatch
```

## Development

The platform-independent code is covered by unit tests that run headless (no Binary
Ninja required):

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest PyHamcrest requests-mock PySide6
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest tests/unit -q
```

The `tests/unit/views` smoke tests build the PySide6 result views (requires PySide6).

## License

MIT — see [LICENSE](LICENSE).
