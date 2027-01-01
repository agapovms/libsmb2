# Changes of PhotoWoven to AMSMB2

This folder is a copy of AMSMB2 (https://github.com/amosavian/AMSMB2), revision
`8d8e19ebeaf71cca1f66b3689034b58ba333c44f`, with libsmb2 7.0.0 (https://github.com/sahlberg/libsmb2)
at revision `62a861a043fadb69ee375464efb17e94099f8f76`. Both are under the GNU Lesser General Public
License 2.1 (`LICENSE`, `Dependencies/libsmb2/COPYING`, `Dependencies/libsmb2/LICENCE-LGPL-2.1.txt`).
AMSMB2 itself uses an older revision of libsmb2 (`aedafb2`).

PhotoWoven changed the files below on 2026-12-22, 2026-12-26, 2026-12-27 and 2027-01-01. Each changed source file has a notice at its top.

| File | Change | Reason |
|---|---|---|
| `Dependencies/libsmb2/include/module.modulemap` | The three `dcerpc` headers are removed, `smb2/libsmb2-share-enum.h` is added. | libsmb2 7.0.0 moved DCE/RPC to a library of its own, which PhotoWoven does not use. The list of shares is now in `libsmb2-share-enum.h`. |
| `AMSMB2/Parsers.swift` | The list of shares is read from `smb2_share_enum_reply`. | The old structure is not in libsmb2 7.0.0. |
| `AMSMB2/Context.swift` | New names of the constants for shares. `isActive` looks at the context and its socket, not at `smb2_context_active`. | In libsmb2 7.0.0 only the contexts of a server are on the list of active contexts. For a client the old question always has the answer "no", so each connection looked closed. |
| `AMSMB2/FileHandle.swift` | The four new `*_raw` fields of `smb2_file_basic_info` get 0. | libsmb2 fills them when it reads. It does not send them. |
| `AMSMB2/FileHandle.swift` | The seconds of a file date are read as a signed number. The time 0 (the year 1601) is no date. Changed on 2026-12-26. | libsmb2 7.0.0 gives a negative number for a date before 1970, in an unsigned field. The old conversion stopped the app when it listed a folder with such a file. |
| `AMSMB2/AMSMB2.swift` | `client.seal` is set only when the caller asks for encryption. Changed on 2026-12-26. | In libsmb2 7.0.0 the value `false` means "no encryption at all". A server or a share that requires encryption then refused the connection. Without a value libsmb2 encrypts when the server or the share requires it. |
| `AMSMB2/AMSMB2.swift` | New function `readDirectory(atPath:block:_:)`. Added on 2026-12-27. | It gives the items of a directory in blocks. The attributes of a directory with tens of thousands of items do not fit into the memory of an app extension. |
| `Dependencies/libsmb2/lib/aes128ccm.c` | AES-CCM uses the AES instructions of ARMv8 processors. The old code stays for other processors. Changed on 2026-12-27. | The old code made the AES key schedule again for each 16 bytes and worked one byte at a time. This limited encrypted SMB to about 20 to 40 MB/s on a Mac. The results are the same: run `scripts/check_smb_encryption.sh`. |
| `Dependencies/libsmb2/lib/aes.c` | One block of AES uses the AES instructions of ARMv8 processors. The old code stays for other processors. Changed on 2026-12-27. | The signature of an SMB3 message uses this function for every 16 bytes. |
| `Dependencies/libsmb2/lib/libsmb2.c` | An open for reading only also gives the share access "delete". Changed on 2027-01-01. | Without it a server refuses to delete or move a file while the app, or a connection that the app lost, has the file open for reading (`STATUS_SHARING_VIOLATION`). |
| `Package.swift` | The test target `AMSMB2Tests` and the package `swift-atomics` are removed. | PhotoWoven does not ship the tests of this package. |

The lock that PhotoWoven had in `lib/init.c` is gone: libsmb2 7.0.0 has its own correction (commit `565460d`,
"keep only a server's contexts on the active list").

libsmb2 7.0.0 can still get the signal SIGPIPE from a TCP connection that the server closed. PhotoWoven ignores the signal
at the start of the app (`PhotoWovenApp.init`). Do not remove that line.

Files that PhotoWoven did not copy, because the package does not build them for the app: `AMSMB2Tests`,
`Dockerfile`, `Makefile`, the CI and format files, and the folders `examples`, `libdcerpc`, `tests`, `utils`,
`packaging`, `cmake`, `lib/dreamcast`, `Xbox` and `Xbox 360` and the build files of libsmb2.

The source of the two revisions is public at https://github.com/amosavian/AMSMB2/tree/8d8e19ebeaf71cca1f66b3689034b58ba333c44f
and https://github.com/sahlberg/libsmb2/tree/62a861a043fadb69ee375464efb17e94099f8f76

The changed source is public at https://github.com/agapovms/libsmb2/tree/photowoven-1.11.
That branch is libsmb2 at the revision above with the changed `include/module.modulemap`. Its folder `AMSMB2-PhotoWoven`
has the changed AMSMB2. To build the package:

1. Copy the folder `AMSMB2-PhotoWoven` to a new place.
2. Copy the folders `include` and `lib` of the branch into `Dependencies/libsmb2` in that new place. Leave out `lib/dreamcast`.
3. Run `swift build` there.
