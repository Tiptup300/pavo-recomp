# Names (step 3b)

One CSV per module, `names/<module>.csv`, applied to the Ghidra project by
`ghidra/scripts/ZuneApplyNames.java` (through `tools/decompile.ps1` or the faster
`tools/rename.ps1`). Names live here, never as hand edits in `decomp/`.

```
module,address,level1,level2,level3,level4,name,note
zmedia_serv.dll,0x4182a40,Media,Playback,Queue,,Shuffle,called from Now Playing
```

- Up to four hierarchy levels above the name; any level can be blank.
- In Ghidra they become nested namespaces (`Media::Playback::Queue::Shuffle`).
- In the exported C they're joined with double underscores
  (`Media__Playback__Queue__Shuffle`).
- A function at the address gets renamed; otherwise the label there does (data, structs).
- Rejected and reported: a row with more than four levels, a bad name or address,
  or a name used twice at the same path.

## Taxonomy and workflow

Level 1 is the subsystem: `UI`, `Library`, `Media`, `Services`, `Platform`, `Runtime`.
See `docs/tools.md` for the table and the `zq` naming loop. `*.suggested.csv` files are
generated proposals; `zq adopt <module>` moves them into `<module>.csv`.
Names never contain `__`, which is reserved for the flattened C form.
