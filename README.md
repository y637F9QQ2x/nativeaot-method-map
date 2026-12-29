# NativeAOT Method Map

A Binary Ninja plugin that names the functions of .NET NativeAOT executables and libraries.

A NativeAOT image is native code with no symbols, so Binary Ninja shows its managed methods as `sub_...`
functions. To print exception stack traces, the NativeAOT compiler (ILCompiler) embeds a stack trace
method map that links the entry point of each compiled method to the method's NativeFormat metadata
(owning type, name, signature and generic arguments). NativeAOT Method Map decodes that map and the
embedded metadata in pure Python and applies the names, so `sub_140035b60` becomes
`Demo.App.Program::Compute` with the comment ``NativeAOT: Demo.App.Program.Compute(List`1)``.

What it does:

- Finds the NativeAOT ReadyToRun (RTR) header with a signature scan of the view's data segments (and of
  its code segments if none is found there), validates the header and its section table, and reports
  the version. RTR versions 9 (.NET 8), 10 (.NET 9) and 16 (.NET 10) are supported. Any other version
  stops with a report and changes nothing.
- Decodes section 327 (the stack trace method map) and section 313 (the embedded NativeFormat
  metadata): type definitions, type references, type specifications, namespaces, method signatures,
  generic arguments and constant strings.
- Names each entry point `Namespace.Type+Nested::Method<GenericArgs>` and comments it with the method's
  signature in the form .NET stack traces use, its framework or app kind and its assembly. When several
  methods share one body (identical code folded by the compiler), the other names are listed in the
  comment.
- If the image was built without stack trace data (`StackTraceSupport=false`), falls back to the
  reflection InvokeMap (sections 306 and 308, with the TypeMap, section 301, to resolve each method's
  declaring type). These names cover only methods that are reflection-invokable and are marked as
  partial in their comments.
- Classifies methods as framework or app code by namespace and assembly name. Framework prefixes are
  `System`, `Microsoft`, `Internal` and `Interop` by default (configurable), and the assemblies
  `mscorlib` and `netstandard` also count as framework.
- Creates functions at entry points Binary Ninja's analysis did not find, tags app methods (or all
  methods), and stores the report in the view's metadata.
- Applies everything as one undo step, and never replaces a name that is not Binary Ninja's default
  `sub_` name (a user name, a name from debug information or one set by another plugin) unless
  Replace Existing Names is on.

The names were checked against the PDBs of x64 Windows test programs published with .NET 8, 9 and 10
(the compiler's own symbols as the reference); see [Limitations](#limitations).

## Installation

Install through the Extension Manager (`Plugins > Manage Extensions`), or clone this repository into
your Binary Ninja user plugins folder. The plugin is pure Python and needs no other packages. It
requires Binary Ninja 6.0 or later.

## Usage

Open a NativeAOT image, then run:

- `Plugins > NativeAOT Method Map > Apply Method Names`: finds the method map, names the functions,
  writes the comments and tags, and shows the report. Run it again after changing settings; names it
  set earlier are updated and nothing is duplicated.
- `Plugins > NativeAOT Method Map > Show Report`: analyzes the image without changing the view and
  shows the report (useful as a dry run).
- `Plugins > NativeAOT Method Map > Export JSON...`: writes every recovered method (address, RVA, name,
  signature, namespace, assembly, framework or app kind, source and folded aliases) to a JSON file.
- `Plugins > NativeAOT Method Map > Remove Annotations`: removes the names, comments and tags this
  plugin applied (one undo step) and restores user names that Replace Existing Names had replaced.
  Names changed by hand since they were applied are kept. Functions the plugin created stay. Only the
  tags this plugin added are removed; tags you added by hand with the same tag type stay.

The work runs in a background task that shows its progress and can be cancelled; a cancelled run
changes nothing. The report lists the RTR header and its sections, the coverage (map entries, named
entry points, framework and app methods, folded addresses, entries that could not be decoded, functions
in the view and functions still without a name) and the methods per namespace and assembly.

## Settings

All settings are in the `NativeAOT Method Map` group (`nativeaot_method_map.*`).

| Setting | Title | Default | Meaning |
| --- | --- | --- | --- |
| `nativeaot_method_map.frameworkPrefixes` | Framework Prefixes | `System`, `Microsoft`, `Internal`, `Interop` | A method is framework code when its namespace or assembly equals a prefix or starts with it and a dot. |
| `nativeaot_method_map.overwriteNames` | Replace Existing Names | off | Also rename functions that already have a name other than the default `sub_` name. |
| `nativeaot_method_map.createFunctions` | Create Missing Functions | on | Create a function at an entry point Binary Ninja did not find. |
| `nativeaot_method_map.comments` | Write Signature Comments | on | Comment each named entry point with its signature, kind and assembly; other comments are kept. |
| `nativeaot_method_map.tagMode` | Tag Methods | `app` | `none`: no tags; `app`: tag app methods (tag type `NativeAOT app`); `all`: tag every named method (`NativeAOT app` or `NativeAOT framework`). |
| `nativeaot_method_map.useInvokeMap` | Use InvokeMap Fallback | on | Without stack trace data, name the reflection-invokable methods from the InvokeMap. |

## Limitations

- Only the three RTR versions listed under Features are read. Other versions, including .NET 7 and
  future ones, fail closed with a report until their layout is added.
- Not for ReadyToRun (R2R, crossgen) assemblies or other .NET formats; they have no NativeAOT RTR header.
- Only methods listed in the stack trace map are named. Methods the compiler marked as hidden from stack
  traces without metadata, and compiler-generated stubs with no metadata, stay unnamed (the report counts
  them). With the InvokeMap fallback, only reflection-invokable methods are named, and the entry point of
  an instance method on a value type may be its unboxing stub (the comment says so).
- Generic code shared between instantiations is named after the generic definition (for example
  ``Box`1::Get``); the instantiation arguments of the owning type are not shown, as in .NET stack traces.
- Names are applied as plain user symbols; types and calling conventions are not changed.
- Verified offline against x64 Windows PE test programs. ARM64, x86, 32-bit ARM and Linux ELF images
  follow the same format but have not been checked against reference symbols.
- Images of more than 1 GiB of readable segments are read only up to that size; the report then says so.
  A read that returns fewer bytes than the file backs is read as zeros and noted in the log and the
  report's View section.
- The plugin records what it applied in the view's metadata (`nativeaot_method_map.state`). If that
  record was written by a newer version of the plugin, Apply Method Names and Remove Annotations change
  nothing and say so; update the plugin. If the record is damaged, it is kept under
  `nativeaot_method_map.state.unreadable` before anything changes, the readable part is used, and the log
  and report say so; annotations that match this plugin's own output exactly are then taken as its own,
  but earlier user names whose record was lost cannot be restored by Remove Annotations.
- An image whose stack trace map uses a command bit this version does not know (a newer runtime that
  extends the format within a supported RTR version) is rejected as a whole, not entry by entry.
- Names longer than 2048 characters are shortened and end in `...`; long generic argument and parameter
  lists are read only as far as fits in that length (a list cut short also ends in `...`). The report
  counts shortened names and the log warns about them.
- The names one analysis keeps (symbols and signatures together) are capped at 134,217,728 characters,
  which bounds memory and the size of what Apply writes into the view. Real images use far less; past
  the cap naming stops, the named methods are kept, and the report and log say how many entries were
  left unnamed. One address lists at most 64 other names of folded methods; more are counted in the
  report but not listed.
- At most 1,000,000 entries are read from the stack trace map, the InvokeMap or the TypeMap, and counted
  in the VirtualInvokeMap (real images hold far fewer methods); a larger map is read up to that count, the
  log and report say how many entries were left out, and the JSON export marks the entry count as a lower
  bound (`entries_truncated`). The header scan examines at most 65,536 signature matches (4,096 aligned
  candidates) and warns when it stops early.
- With the InvokeMap fallback, a metadata record that cannot be read while methods are matched to their
  declaring types is skipped and counted in a warning. Names whose declaring type was then inferred from
  an incomplete index say "declaring type uncertain" in their comment, and so do names whose TypeMap
  entry names a type that does not declare the method (the report counts these conflicts).
- If one Binary Ninja call fails while a method is annotated, only that method is skipped: the others
  are still annotated, and the report and log list how many failed with the first error. A name it kept
  is recorded, so Remove Annotations removes it. If the first methods all fail, the view itself is the
  problem and the whole apply is undone. If the tag types cannot be created, no tags are added.
- Stack trace map entries without an owning type are counted as hidden only when they carry the hidden
  bit; others are malformed and counted as not decoded.
- Problems reading the view (failed reads, unreadable segment properties, a damaged stored record) are
  logged at warn level and listed in the report's View section and in the JSON export's `view_warnings`.
- The work spent on one method entry, and on the whole analysis in proportion to the size of the metadata
  and map sections, is capped. Ordinary images stay far below the cap; crafted data can keep the
  background task busy for a time that grows with the size of those sections (on the order of half a
  minute per MB on a typical machine) until it is cancelled or reaches the cap. Entries past a cap are
  counted as not decoded, and the report and log say where naming stopped.

## Prior art

- [binja-nativeaot](https://github.com/YungBinary/binja-nativeaot) by YungBinary (MIT License text) is a
  Binary Ninja plugin that recovers the NativeAOT type hierarchy (MethodTables), virtual method slots and
  frozen string literals; it is a port of [ida-nativeaot](https://github.com/Dump-GUY/ida-nativeaot) by
  Dump-GUY (MIT), itself a port of [ghidra-nativeaot](https://github.com/Washi1337/ghidra-nativeaot) by
  Washi (MIT). NativeAOT Method Map adds names for methods from the stack trace method map, including
  non-virtual ones, and can run alongside binja-nativeaot: it keeps the names that plugin sets unless
  Replace Existing Names is on.
- [disrobe](https://github.com/1-3-7/disrobe) by 1-3-7 (source-available license) is a standalone
  decompiler and deobfuscator whose `dotnet native-aot` command reports NativeAOT metadata names outside
  Binary Ninja.
- The format follows the public [dotnet/runtime](https://github.com/dotnet/runtime) sources (MIT, .NET
  Foundation): the ILCompiler writers (`ReadyToRunHeaderNode`, `StackTraceMethodMappingNode`,
  `ReflectionInvokeMapNode`, `TypeMetadataMapNode`), the NativeFormat metadata reader and the runtime's
  stack trace metadata support, together with Michal Strehovsky's public notes on the NativeAOT format.

No code from these projects is used; this implementation follows the public dotnet/runtime sources and
documentation. This plugin is not affiliated with or endorsed by Vector 35, Microsoft, the .NET Foundation
or the authors of the projects above.

## Development

The core (`nativeaot_method_map/core/`) is pure Python with no Binary Ninja imports; the tests use a small
stand-in for the Binary Ninja API (`tests/fake_binaryninja/`) and build synthetic NativeAOT images with
`tests/naot_builder.py`. Run them as CI does, under Python 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

`coverage report` fails below 90 % line and branch coverage of the core. Opt-in environment variables:

| Variable | Effect |
| --- | --- |
| `NATIVEAOT_METHOD_MAP_SAMPLES` | A folder of NativeAOT PE files (`*.exe`, `*.dll`) to analyze; each must yield method names with no undecodable entries. |
| `NATIVEAOT_METHOD_MAP_PERF` | Also check generous time budgets in the fuzz tests (off by default; CI runners vary in speed). |
| `BN_INSTALL_DIR` | A Binary Ninja installation whose Python API the API conformance test compares with the stand-in. |

## License

The `.github/workflows/release.yml` workflow is copied unmodified from Vector 35's
[Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT license).

MIT, see [LICENSE](LICENSE).
