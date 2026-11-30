# Container Formats Pack

A Binary Ninja helper plugin that identifies and unpacks firmware, installer and
archive containers. All parsing is done in pure Python with the standard library
only; codecs the standard library lacks (LZX, Quantum, PPMd, BCJ2, Deflate64,
LZO, LZ4, Zstandard on Python < 3.14, AES, UDF) are implemented in the plugin.
No external tools or packages are needed, and nothing is sent over the network.

## Usage

All commands are in **Plugins > Container Pack**. They read the bytes of the file
behind the current view (its Raw view), detect the container format and do their
work in a background task, which can be cancelled from the task list. Problems are
reported in the log and a message box. When several formats match a file (a
polyglot, or an executable that is also a PyInstaller archive), you are asked which
one to use (cancelling that choice cancels the command); the report lists the others
under "Also matches". Every command asks for the password of an encrypted 7-Zip
archive, also when its header (the list of entries, `-mhe=on`) is encrypted. When no
format is detected, the message points at Scan for Embedded Containers, which finds
a container behind a stub (a self-extracting archive) or inside a firmware image.

| Command | What it does |
|---|---|
| Identify Container | Shows a report: format, header details, and every entry with size, file offset (when stored uncompressed and contiguously), modification time, SHA-256 and notes. Entries that are containers themselves are pointed out. Nothing is written to disk. If the entries cannot be listed (a limit, a missing password, corrupt data), the report still shows the format and header and says why. A small summary is kept in the database metadata (see below); it does not mark the database as modified. |
| Extract All Entries... | Parses the file first, then asks for a folder (the input file's folder is suggested) and writes every readable entry into a new subfolder `<file name>.extracted` (or `-2`, `-3`, ... if that exists). Empty directories, modification times and (on Linux and macOS) executable bits are recreated where the format records them. `_container_pack_manifest.json` in that folder lists, for every entry, the original name, the path written, size, file offset, SHA-256 and status. If entries are themselves containers (a CAB inside an MSI, for example) you are offered to unpack them too, into `<entry>.extracted` folders, three levels at most. The outer container and all nested ones share one extraction limit: a nested container that would exceed what is left of it (or cannot be parsed) stays packed, is named in the log, and the others are still unpacked. The completion message counts the outer entries and the nested ones separately. Existing files are never overwritten, and no folder is created when nothing is readable. |
| Extract One Entry... | Lists the readable entries as `#N name (size)`, numbered as in the report, then saves the chosen one to a file you pick. Archives with more than 300 entries first ask for an entry number (`#12`) or part of a path; when that text still matches more than 300 entries you are asked to narrow it down (typing the same text again lists the first 300, and the list says how many are not shown). |
| Open Entry in New Tab... | Like Extract One, but writes the entry to a temporary file and opens it in a new tab, e.g. a boot image kernel or an MSI's embedded CAB (which you can then identify in turn). For UF2 images the Open with Options dialog appears so you can set the image base address shown in the entry notes. |
| Annotate Entry Offsets | Adds a comment and a "Container entry" tag (browse them in the Tags view) where each entry stored uncompressed in the file begins, in one undo step. Your own comments and tags at those addresses are kept; running it again replaces the comments and tags it placed before instead of adding duplicates. In a Raw view the address is the file offset; in other views the offset is mapped through the view's segments. A message says how many were placed and why the others were not (compressed entries have no file offset; offsets outside the view's segments, e.g. a PE overlay, are not mapped). When nothing could be placed in a PE/ELF view you are offered to annotate the Raw view instead. |
| Scan for Embedded Containers... | Searches the whole file for container signatures (7-Zip, CAB, SquashFS, compound files, Android images, sparse images, UF2, ISO 9660/UDF, ASAR, PyInstaller), validates every hit with the format's own checks, and lists them by file offset. Pick one to show its report, extract all its entries, extract or open one of its entries (the payload of an SFX, the kernel in a firmware blob), or annotate its entry offsets. Use this for firmware blobs and self-extracting archives (a 7-Zip or CAB SFX is a stub followed by the archive). |

Entries that cannot be produced (unsupported or corrupt data, symbolic links,
device nodes, files stored outside the container, a wrong password) are listed in
the report as "not readable" with the reason; their Size column shows the size the
container records, in parentheses, or `-` when it is unknown.

Entry names come from untrusted data, so before anything is written every path
component is sanitised: `..`, empty and absolute components are dropped,
characters Windows rejects and control characters become `_`, reserved device
names (`CON`, `NUL`, `COM1`, ...) get a `_` prefix, long components are
shortened, and clashing names (compared case-insensitively, also against
directories other entries need or the container records) get a `~N` suffix;
directories are never renamed, so the files of a directory land in it. The completion message says
how many names were changed; the manifest maps each one. The resolved directory
of every file is checked to be inside the extraction folder.

## Formats

| Format | What is read | Not supported |
|---|---|---|
| **UF2** | One image per family ID and contiguous address range (holes of up to 1 MiB are zero-filled, as `uf2conv.py` does; larger holes start a new entry); files carried in file-container blocks. MD5 checksums (flag `0x4000`) are verified, extension tags (version, description, page size, SHA-2, device type) decoded, and missing or repeated block numbers noted. All family IDs of `uf2families.json` are known. Blocks flagged "not main flash" and invalid blocks are skipped. | |
| **Android sparse image** | The expanded image (RAW, FILL and DONT_CARE chunks; CRC32 chunks are verified and mismatches noted). Real system/vendor images usually expand to 1-8 GiB: raise the extraction limit for them (the report tells you how far). | |
| **Android boot image** (header v0-v4) | `kernel`, `ramdisk`, `second`, `recovery_dtbo`, `dtb`, `boot_signature` as present, laid out as `unpack_bootimg.py` does; the report shows OS version, patch level, board name, command line, and whether the v0-v2 SHA-1 image id matches. An Android Verified Boot footer is reported and its `vbmeta` listed. MediaTek 512-byte section headers are recognised and the payload behind them offered as `<section>.payload`. Unknown header versions are parsed with the v0 layout and flagged. | |
| **Android vendor boot image** (`VNDRBOOT`, v3-v4) | The vendor ramdisk (v3) or each vendor ramdisk fragment with its name, type and board id (v4), the DTB, the vendor ramdisk table and bootconfig. | |
| **7-Zip** | Every coder graph, including BCJ2's four streams and filters in front of any coder: Copy, LZMA, LZMA2, Deflate, Deflate64, BZip2, PPMd (variant H), BCJ2, BCJ (x86), PPC, IA64, ARM, ARMT, ARM64, RISC-V, SPARC, Delta, SWAP2/SWAP4, and 7zAES (AES-256; a password is asked for, also for encrypted headers, `-mhe=on`). Compressed ("encoded") headers; solid and non-solid archives; empty files and directories; modification times and Unix modes. Unix FIFOs, devices, sockets and symbolic links, and Windows reparse points (`-snl`), are listed but not extracted. Packed-stream, folder and file CRC-32s are verified and mismatches noted. Archives embedded in a self-extractor are found with Scan for Embedded Containers. | Multi-volume archives; external codecs (ZSTD, Brotli, LZ4 of 7-Zip forks) |
| **Microsoft Cabinet** | Uncompressed, MSZIP (with history across blocks), Quantum and LZX folders (window 32 KiB-2 MiB, Intel E8 translation); data-block checksums are verified; file dates and attributes are kept; files continued from or into another cabinet of a set are reported. | |
| **OLE2 compound file** (MSI, legacy Office, Outlook .msg, ...) | Every stream, named by its storage path; version 3 and 4 files, FAT, MiniFAT and DIFAT chains. Windows Installer stream names are decoded the way 7-Zip shows them. The summary property sets (title, author, dates, application, company, ...), the root CLSID and modification time are shown in the report. OLE 1.0 Package objects (`\x01Ole10Native`) are unwrapped into the embedded file, and streams the directory tree no longer reaches are listed under `[orphaned]/`. | |
| **Electron ASAR** | Every file stored in the archive; `integrity` hashes are verified for the whole file and per block (the first bad block is named). Symbolic links (with the in-archive target when it is stored) and files kept in `.asar.unpacked` are listed but not extracted. | |
| **SquashFS** | Version 4.0 with gzip, xz, lzma, LZO, LZ4 or zstd (on Python older than 3.14 by a slower pure-Python decoder); versions 2.0-3.1 in little- or big-endian byte order (`hsqs`/`sqsh`, e.g. MIPS router firmware), including vendor images whose blocks are LZMA. Fragments, sparse blocks, basic and extended inodes; modification times and modes. Symbolic links, devices, FIFOs and sockets are listed. | SquashFS 1.x |
| **ISO 9660 / UDF** | Every file. Rock Ridge names, links, modes, continuation areas and relocated directories when present, otherwise Joliet, otherwise an ISO 9660:1999 enhanced volume, otherwise plain names. UDF 1.02-2.60 (physical, metadata and virtual partitions; 512- to 4096-byte blocks), on its own or next to ISO 9660: the richer tree is used, and the report says when the ISO 9660 tree is only a stub (Windows and most DVD/Blu-ray images). El Torito boot images become `[BOOT]/<n>-<platform>-<emulation>.img`. Multi-extent, interleaved and extended-attribute files; the last session of a multi-session disc; raw 2352-byte (Mode 1, Mode 2 Form 1) and 2336-byte sector images. | UDF sparable-partition remapping, VAT of UDF 1.50 |
| **PyInstaller archive** | Every TOC entry of the CArchive appended to the executable (PyInstaller 2.0 and 2.1+ cookies). Scripts and modules become `.pyc` files with a valid header; the PYZ archive is unpacked into `<archive>_extracted/<module path>.pyc` (its table of contents is read by a restricted marshal reader that never executes anything), including PYZ archives encrypted with `--key` (PyInstaller 4-5). Symbolic links and runtime options are listed but not extracted. | Decompiling bytecode |

## Resource limits

Containers are hostile input, so every parser is bounded:

* **Extraction limit** (default 256 MiB per command): decompressed bytes, including
  compressed metadata such as SquashFS tables and 7-Zip headers, are counted against
  it as they are produced, and separately the total size of all extracted entries
  (so entries that overlap in the file cannot multiply a small input). Hitting the
  limit stops the command; the message says how much would be needed and to what
  value to raise the setting. When Extract All unpacks nested containers, the limit
  covers all levels together, and a nested container that does not fit is skipped
  (with a note) rather than stopping the command. The PPMd model memory a 7-Zip archive asks for must fit
  within the limit too.
* **Input size limit** (default 2048 MiB): larger files are not read.
* **Memory**: the whole input file and every decoded entry are held in memory, so a
  command can need roughly the input size plus twice the extraction limit. Keep that
  in mind before raising the limit to several GiB for sparse or disc images.
* Entry counts are bounded by what the input can describe (and never exceed one
  million), directory nesting is followed to 64 levels, every chain, tree and table
  walk is cycle-checked, and LZMA dictionary sizes are clamped to the data being
  decoded. Sizes recorded in a container are validated against the input (or, where
  a format can legitimately expand, against the extraction limit) before memory is
  allocated for them.
* Malformed input is reported as a parse error for the container, or as an error
  on the affected entry when the rest of the container is still readable.

The pure-Python codecs are much slower than native ones (PPMd and AES run at
roughly 0.1-1 MB/s, Zstandard and LZX at several MB/s); cancel the task if a large
container takes too long.

## Settings

Under **Settings > Container Pack**:

| Setting (title) | Key | Default | Meaning |
|---|---|---|---|
| Extraction limit (MiB) | `containerPack.maxExtractMiB` | 256 | The extraction limit described above. |
| Input size limit (MiB) | `containerPack.maxInputMiB` | 2048 | The input size limit. |
| Formats | `containerPack.formats` | all | Formats tried during detection; an empty list enables all. |

## Metadata

Identify and Annotate store a summary (format, entry count, errors, bytes) under
the database metadata key `container_pack.summary`. Read it from the Python console
with `bv.query_metadata("container_pack.summary")`.

## Development

The test suite runs without Binary Ninja, against a small fake of its API in
`tests/fake_binaryninja`:

```
python -m pytest tests/
```

It covers, for every format:

* known-answer vectors made by the reference tools -- 7-Zip 26.01, `makecab.exe`,
  libmspack's test files, Windows structured storage, Windows Installer and the
  Windows UDF 2.50 driver, `mksquashfs` 2.2, 3.4 and 4.7.5, `mkudffs`,
  `genisoimage`, `xorriso` 1.5.6, `pycdlib` 1.20, AOSP `mkbootimg.py` and
  PyInstaller's own archive writers (see `tests/vectors/SOURCES.txt`); there is
  no Quantum compressor any more, so the Quantum cabinets come from a test encoder
  and were checked with Windows `expand.exe` and cabextract -- and structures
  assembled by hand from the format specifications;
* cross-checks of the pure-Python decoders against the standard library (zlib,
  liblzma filters, `compression.zstd` on Python 3.14) and published test vectors
  (FIPS-197 and SP 800-38A for AES, XXH64);
* round trips through independent writers in `tests/builders.py`;
* truncated input at every (or every few) byte offsets, corrupted fields, and
  decompression-bomb and overlap amplification limits;
* seeded mutation fuzzing of every parser (`random.Random(42)`), which must only
  ever produce entries or a `ParseError`.

`tests/test_api_conformance.py` additionally checks the Binary Ninja functions and
enum values the plugin uses against a local installation when one is found (set
`BN_INSTALL_DIR` to point at it); it is skipped otherwise.

## License

MIT, Copyright (c) 2026 Kazuma Matsumoto. See `LICENSE`.
