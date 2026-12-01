# Naming toolkit

The loop for each naming round:

1. Find work: `zq status --frontier 5`, `zq xref <string>`, `zq ioctl`, `zq com`,
   `zq vtables --xui-only`.
2. Read: `zq show <fn> --sites`, `zq callers <fn> -d 3`, `zq calls <fn> -d 2`, `zq path A B`,
   `zq cases <fn> --any`.
3. Name: `zq name <fn> Level1/Level2/.../Name "note"` (validated: at most four levels,
   level 1 from the taxonomy, identifiers without `__`, unique path), or many at once with
   `zq name --batch FILE`. Globals: `zq name --data module!0xADDR ...`. Undo: `zq unname`.
   Generated suggestions go through `zq adopt <module>`.
4. Spread: `zq twins --suggest`, `zq vtables --suggest`, `zq rules --suggest`, then `zq adopt`.
5. Re-export: `powershell -File tools/rename.ps1` (applies `names/*.csv` in Ghidra for the
   modules whose CSV changed, `-All` for every module, then re-exports
   `decomp/<module>/<module>.c` and `graph.json`). Removed rows are reset in Ghidra.
6. Report: `zq status --since HEAD` (coverage plus names added this round), then
   `tools/commit.sh`.

`zq` overlays `names/*.csv` on every lookup, so names show up before step 5. The C
from `zq show` substitutes them as well.

## The ten tools

| # | Tool | What it does |
|---|---|---|
| 1 | `ZuneExportGraph.java` | Writes `decomp/<module>/graph.json` after every export: each function's name path, symbol source, size, direct callees (internal, or `ext:LIB::Name`), computed-call sites, strings and globals referenced (following ARM literal pools), and a fingerprint that ignores addresses. Also function-pointer tables with the functions that reference them, and exports. |
| 2 | `zq calls` / `callers` / `path` | Call trees to any depth across modules, plus the shortest call path. `*` marks unnamed functions. |
| 3 | `zq xref` | Functions using a string (substring match), a global address, or a numeric constant (searched in the C). |
| 4 | `zq show` | One function: callers, callees, strings, indirect-call count, then its C with live names. |
| 5 | `zq link` | Cross-module edges: imports resolved to the exporting module's function, and service channels (a reference to a `ZME0:`-style client descriptor in `.data` links to that service's `XXX_IOControl`). |
| 6 | `zq ioctl` | Control codes: `DeviceIoControl` sites with constant codes (following wrapper parameters up to three levels), and the case labels in each kept service's dispatcher. |
| 7 | `zq com` | COM: `CoCreateInstance`/`QueryInterface` GUIDs named from the Windows SDK (`tools/comkb.py`: 13,830 GUIDs, 7,201 vtable layouts), and `obj->vtbl+N` calls resolved to `Interface::Method`. `~` means the interface was inferred from the same `this` field elsewhere in the module. |
| 8 | `zq vtables` | Function-pointer tables and XUI classes: the class name, base class, register/unregister functions, ObjectProc/CreateInstance/DestroyInstance, the constructor, and the vtable it installs. `--suggest` writes names. Shared functions go under the common base class (or `UI::Shared`). |
| 9 | `zq twins` | Identical functions across modules (same fingerprint). `--suggest` spreads a name only when every module has exactly one copy and the copies agree on system calls and strings. |
| 10 | `zq name` / `adopt` / `status` | Add a validated name; move suggestions into `names/<module>.csv` (duplicate paths get `_2`, ...); see coverage per module and the unnamed frontier per cut-line integration. |

Also `zq cases <dispatcher>`: a switch's case → adapter(ctx, handler) table, which
`tools/zme_commands.py` uses to write `docs/zme-commands.md`; `--any` lists the calls in
each case of any switch.

### Tools pass (naming round 3)

| Tool | Change |
|---|---|
| `ZuneExportGraph.java` | `drefs` per function: data words holding its address outside literal pools and `.pdata` (vtables, callback structs, class records) |
| `ZuneApplyNames.java` | resets names whose row was removed (prints `RESET`), so Ghidra never keeps stale names |
| `rename.ps1` | re-exports only modules whose names CSV changed; `-All` forces every module |
| `zq show` | table slots and data that point at the function; `--sites` prints each caller's line |
| `zq callers` | address-taken edges (`[ref]`): callbacks, constructors storing vtable entries |
| `zq vtables` | XUI class records passed to any register helper, so xuidll's own 46 controls are found |
| `zq rules` | certain names from code shape: API pass-through wrappers, callbacks of named code (`ThreadProc`, `TimerProc`, `Compare`, `WindowProc`), scalar deleting destructors of named destructors, destructors behind named `DeleteThis` slots, constant-return stubs (`Runtime::Stub`), and `__except` filters (`Runtime::Seh`) found as the HandlerAddress of C_SCOPE_TABLE records `{1, begin, end, filter, jump}` |
| `zq name` / `unname` | `--batch`, `--data` (globals; live-substituted in `zq show`), taxonomy check on level 1, removal |
| `zq status` | names per level 1; `--since REF` lists names added, renamed or removed |
| `zq cases` | `--any` for switches that aren't adapter tables |

Supporting files: `tools/comkb.py` (COM knowledge base, from the installed SDK headers),
`tools/suggest.ps1` with `ZuneSuggestNames.java` (debug-string names), and
`ZuneApplyNames.java` (applies the CSVs in Ghidra).

## Taxonomy (level 1)

| Level 1 | Covers |
|---|---|
| `UI` | XUI classes and scenes: `UI::<ClassName>::<Method>`; shared code goes under the base class or `UI::Shared` |
| `Library` | the music library on top of the database engine: zmedia_serv's global database for `zunedb.dat` |
| `Media` | playback: queue, DirectShow graph, filters |
| `Services` | service plumbing: `Services::<Service>::Ioctl::Dispatch<code>` |
| `Platform` | wrappers over Windows CE (paths, registry, files, threads) and shared engines linked into several modules (`Platform::Database`: the store engine behind zunedb.dat and zconfig_serv's store) |
| `Runtime` | C runtime and compiler support: `Runtime::Crt::*`, `Runtime::Security::*` |

## Known limits

- Indirect calls: only COM calls are resolved; other vtable calls still need the class
  work from `zq vtables`.
- `zq rules` only names what follows from shape alone; most matches wait on a named
  destructor or a named caller (`zq rules -v` lists them).
- `ZuneSuggestNames.java` (debug-string names) is exhausted: no unnamed function still
  references a `Class::Method` string.
- `zq ioctl` handler cases are command numbers inside the request buffer (the IOCTL code
  itself is the service id, e.g. 0x200/0x201 for ZME).
- Channel links are conservative: a descriptor ends at its first word that isn't 0, -1
  or a code pointer, which drops two links (shell/splash to ZCO0:) whose functions
  reference the globals right after the 12-byte config descriptor.
