# HAL and Porting

The fwTPM provides hardware abstraction layers (HALs) for the server transport, persistent storage, and the platform clock. Full reference ports for several boards live in the [wolftpm-examples](https://github.com/wolfSSL/wolftpm-examples) repository.

## IO HAL (Transport)

The IO HAL abstracts the transport between the fwTPM server and its clients. Socket builds use TCP sockets (SWTPM protocol) by default. Registering an `FWTPM_IO_HAL` replaces the socket transport with callbacks for an embedded or in-process transport. TIS builds use their separate TIS HAL.

**Callback structure** (defined as `FWTPM_IO_HAL` in `fwtpm.h`):

| Callback | Signature | Description |
|----------|-----------|-------------|
| `send` | `int (*)(void* ctx, int type, const void* buf, int sz)` | Send data to the command or platform client |
| `recv` | `int (*)(void* ctx, int type, void* buf, int sz)` | Receive data from the command or platform client |
| `wait` | `int (*)(void* ctx, int timeoutMs)` | Wait up to `timeoutMs` for data or connections. Returns 0 on timeout or a bitmask: `0x01`=command data, `0x02`=platform data, `0x04`=new command connection, `0x08`=new platform connection |
| `accept` | `int (*)(void* ctx, int type)` | Accept new connection (type: 0=command, 1=platform) |
| `close_conn` | `void (*)(void* ctx, int type)` | Close connection (type: 0=command, 1=platform) |
| `ctx` | `void*` | User context pointer |

The `type` argument is `FWTPM_IO_TYPE_COMMAND` or `FWTPM_IO_TYPE_PLATFORM`. The `send`, `recv`, and `wait` callbacks are required. `wait` must return by its requested timeout so stop requests are observed; override `FWTPM_IO_WAIT_TIMEOUT_MS` to change the default 1000 ms interval. Connectionless transports may omit `accept` and `close_conn`; a transport that provides `accept` must also provide `close_conn` and clean up any partial connection state before returning an accept error.

**Registration:**

```c
FWTPM_IO_HAL myHal;
XMEMSET(&myHal, 0, sizeof(myHal));
myHal.send = my_send;
myHal.recv = my_recv;
myHal.wait = my_wait;
myHal.accept = my_accept;
myHal.close_conn = my_close;
myHal.ctx = &myTransportCtx;

FWTPM_IO_SetHAL(&ctx, &myHal);
```

Register the IO HAL before `FWTPM_Init()`, or after `FWTPM_Init()` but before `FWTPM_IO_Init()`.

## NV HAL (Persistent Storage)

The NV HAL abstracts persistent storage. The default implementation uses a local file (`fwtpm_nv.bin`). For embedded targets, replace it with flash, EEPROM, or other non-volatile storage callbacks.

**Callback structure** (defined as `FWTPM_NV_HAL` in `fwtpm.h`):

| Callback | Signature | Description |
|----------|-----------|-------------|
| `read` | `int (*)(void* ctx, word32 offset, byte* buf, word32 size)` | Read from NV at offset |
| `write` | `int (*)(void* ctx, word32 offset, const byte* buf, word32 size)` | Write to NV at offset |
| `erase` | see `fwtpm.h` | Erase the NV region (used by flash ports and by compaction) |
| `ctx` | `void*` | User context pointer |
| `maxSize` | `word32` | Size of the NV region in bytes |
| `appendOnly`, `writeAlign` | fields | Append-only mode and program granule size (see below) |
| `twoRegions` | field | Keep the journal in two regions, so that a power loss during a full save keeps the state (see [Two regions](#two-regions)) |
| `get_integrity_key` | callback | Supplies a device secret used to authenticate the journal |
| `begin`, `commit` | `int (*)(void* ctx)`, `int (*)(void* ctx, int aborted)` | Optional commit boundaries (see [Power loss](#power-loss)) |
| `read_counter`, `advance_counter` | `int (*)(void* ctx, word32* value)`, `int (*)(void* ctx, word32 value)` | Optional monotonic counter against rollback (see [Rollback counter](#rollback-counter)) |

**Registration:**

```c
FWTPM_NV_HAL myNvHal;
XMEMSET(&myNvHal, 0, sizeof(myNvHal));
myNvHal.read = my_flash_read;
myNvHal.write = my_flash_write;
myNvHal.ctx = &myFlashCtx;

FWTPM_NV_SetHAL(&ctx, &myNvHal);
```

Register the HAL before `FWTPM_Init()`.

### NV Storage HAL for Embedded Ports

NV access goes through `FWTPM_NV_HAL` (`read`, `write`, `erase`, `ctx`, `maxSize`, `get_integrity_key`). The default backend is a file. An embedded port supplies its own HAL and registers it before `FWTPM_Init()`.

The journal is log-structured: a header followed by TLV entries. It has two on-media formats:

| Format | Used by | Integrity MAC |
|---|---|---|
| 4 | The file backend, and every HAL in a build with `FWTPM_NV_FORMAT4` | One MAC behind the last entry, rewritten together with the header after every append (append-only mode: a MAC checkpoint entry per commit) |
| 5 | A HAL registered with `FWTPM_NV_SetHAL()` | A commit record behind the entries of every commit. Nothing that is committed is written again. |

Unless it writes in place (Windows, `FWTPM_NV_FILE_NO_ATOMIC`), the file backend applies the writes of a commit to a new copy of the journal file and makes it current by `rename()` (see [Power loss](#power-loss)), which is why it stays on format 4.

**RSA private keys in the entries.** In both formats the entry of a persistent object and the entry of a cached primary key hold the private key behind a 16-bit size. Bit 15 of that size says what the bytes are: clear, the whole private key (PKCS#1 DER); set, the prime p of an RSA key alone, with the size of p in the other 15 bits. A release that only knows the whole key reads a size with bit 15 set as larger than any key and treats the journal as damaged, rather than use a prime as a key. Do not downgrade a device that must keep its TPM state.

`FWTPM_Init` reads both forms. A whole RSA key is kept as its prime p in RAM when deriving the key from p gives the same key byte for byte, and whole otherwise (see [Persistent RSA keys](building.md#persistent-rsa-keys)). Reading a journal does not write it: an entry with a whole key stays as it is until that object is saved again or until the next full save, which writes every entry in the form RAM has. A power loss during that save keeps the journal before it or the one after it, as for any other save, and both hold the same keys.

Internal flash and NOR are write-once and aligned to the program granularity. For those parts, build with `--enable-fwtpm-nv-appendonly` (`-DWOLFTPM_FWTPM_NV_APPEND_ONLY`, CMake `WOLFTPM_FWTPM_NV_APPEND_ONLY=yes`) and set `appendOnly` and `writeAlign` on the HAL. The journal then runs in append-only mode:

- The header is written only by a full save.
- The end of the journal is found by walking the commit records on load.
- Every record that ends a commit is padded up to `writeAlign`.

The existing `read`, `write`, and `erase` HAL is the integration point. There is no separate adapter.

```c
/* Native flash HAL. In append-only mode the journal only ever calls write()
 * with writeAlign-aligned, forward, into-erased bytes, so write() is a simple
 * flash program; erase() erases the region (sector loop); read() reads raw. */
FWTPM_NV_HAL hal;
XMEMSET(&hal, 0, sizeof(hal));
hal.read = myRead; hal.write = myProgram; hal.erase = myErase;
hal.ctx = myCtx; hal.maxSize = NV_SIZE;
hal.appendOnly = 1;
hal.writeAlign = PROG_SIZE;            /* flash word size, e.g. 16 (STM32H5) */
hal.get_integrity_key = myDeviceSecret;/* recommended on flash */
FWTPM_NV_SetHAL(&ctx, &hal);           /* before FWTPM_Init() */
```

In append-only mode the journal buffers a pending program granule internally and flushes full, aligned granules through `write()`. A programmed cell is never rewritten, and a whole sector is erased only by a full save. The header sector is therefore not erased on every append, and a torn final commit (for example from power loss) is ignored on the next load while all previously committed state survives.

A `get_integrity_key` callback is strongly recommended on flash, so the commit records authenticate the journal and a modified journal is not loaded. Without one the commit records are computed with a fixed key: they still detect a torn commit, but anyone who can write the media can forge them. The key does not stop a rollback to an earlier state: anyone who can write the media can put back an older journal, and on write-once flash clearing bits in the tag or a length of the newest commit makes it read as a cut one, so the journal goes back to the commit before it. A monotonic counter outside the journal stops that (see [Rollback counter](#rollback-counter)). The callback has the signature `int (*get_integrity_key)(void* ctx, byte* key, word32* keySz)`. `keySz` is in/out: on entry it holds the size of the `key` buffer, which is 32 bytes, and on success the callback returns 0 with it set to the key length. A callback whose key does not fit must return an error without writing it. When the callback returns an error, a zero-length key or a length above the size it was given, `FWTPM_Init()` and NV saves fail instead of running without the MAC. Setting `writeAlign <= 1` selects no buffering, so byte-writable NV (EEPROM or FRAM) works with a plain `write()`.

!!! warning
    A full save erases the region before rewriting it, so a power loss during a full save is a vulnerable window on a HAL that has neither two regions nor commit boundaries (see [Two regions](#two-regions) and [Power loss](#power-loss)).

#### Journal format 5

All integers are little-endian. `G` is the write granule: `writeAlign` on an append-only HAL with `writeAlign` above 1, otherwise 1.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `0x35545766` (`fWT5`) |
| 4 | 4 | Version, 5 |
| 8 | 4 | Sequence number of the image, from 1; a full save writes the previous one plus 1 |
| 12 | 4 | Size of the region the image was written for |
| 16 | 2 | `G` |
| 18 | 2 | Flags: `0x0001` one of two regions, `0x0002` append-only, `0x0004` written behind a format 4 journal (see [Format 4 journals](#format-4-journals)) |
| 20 | 4 | Offset of the image in the HAL address space |
| 24 | 8 | Zero |

The header is padded with `0xFF` to a multiple of `G`. One granule (4 bytes when `G` is 1) follows it: the retire slot, which stays erased while the image is in use. The entries start behind that, at offset 36 when `G` is 1. An entry is a 2-byte tag, a 2-byte length and the value, with the same tags and values as format 4.

A commit is the entries of one append, or of one full save, followed by a commit record: tag `0x00F1`, a 32-byte HMAC-SHA256, a 4-byte generation, and `0xFF` padding to a multiple of `G`. When `G` is above 1, one more granule of zeros, the seal, ends the record; it is programmed after the granules before it. The MACs form a chain. The first one covers a fixed label, the header, the entries of the full save and the tag, length and generation of its commit record. Every later one covers the MAC before it, the bytes written since, and the tag, length and generation of its own commit record. The generation is one above that of the commit before it, across full saves and both regions. The key is the integrity key of the HAL.

The loader walks the commit records from the header. The journal is what lies before the last commit record that verifies, and the first commit has to hold the three hierarchy seed records. On an append-only HAL with `G` above 1 and an integrity key, a later commit record that does not verify but has its seal of zeros was written whole, so the journal has been changed: `FWTPM_Init()` fails and the journal is kept as it is. A cut before the seal leaves it erased or under a void record, neither of which is all zeros, and a storage attacker who can only clear bits cannot undo a seal. Whatever follows the last commit record that verifies is otherwise the tail of a commit that was cut and is not loaded:

- A byte-writable HAL writes the next commit over it.
- An append-only HAL cannot. The next start writes a void record (tag `0x00F2`: the offset of the tail, its own offset, an HMAC over the chain value and both offsets) at the first 16-byte and `G` aligned offset behind the last programmed byte, and the journal goes on behind it. Its length is fixed by its offset and `G`; a void record that verifies with any other length fails the start. No erase is needed. When there is no room for the record, a full save rewrites the journal.

#### Two regions

A HAL that sets `twoRegions` gives the journal two regions, `[0, maxSize/2)` and `[maxSize/2, maxSize)`, and the TPM state has to fit one of them. The HAL must have an `erase` callback that changes nothing outside the range it is given, and `maxSize/2` must be a multiple of the erase block, of `writeAlign` and of 16. `FWTPM_Init()` returns `BAD_FUNC_ARG` when the size does not divide or there is no `erase`.

```c
hal.maxSize = 2 * REGION_SIZE;   /* the state has to fit REGION_SIZE */
hal.twoRegions = 1;
```

The journal is in one region at a time. A full save:

1. erases the region that is not in use,
2. writes the header with the next sequence number, the entries and the commit record there,
3. retires the region it came from, by programming the first 4 bytes of its retire slot to zero.

Up to the commit record of step 2 a start loads the region the save came from, and from then on the new one. A start that finds both regions complete loads the one with the higher sequence number and retires the other. A retired region is never loaded, so damage to the region in use cannot bring back the state of an earlier full save.

At start each region is one of: blank (all `0xFF`), live (header, erased retire slot, a first commit record that verifies), retired, incomplete (header, erased retire slot, no first commit record that verifies) or anything else. With no live region:

- When both regions are blank, or one is blank and the other holds an incomplete image with sequence number 1 or only a part of a header, this is the first start or a first start that was cut: the TPM starts with fresh seeds.
- When region 0 starts with a format 4 journal or with a format 5 journal of a HAL that had one region, that journal is loaded and converted (below).
- Anything else is a journal that no power loss leaves behind. `FWTPM_Init()` returns an error, writes a message to stderr and leaves both regions as they are. Erase both regions to start with a new state. A format 4 journal that does not load is handled the same way.

A journal of a HAL that had one region is converted at the first start with `twoRegions`, when the journal ends in region 0 and a full save of its state fits a region: the state is written to region 1 as the first image of the two-region journal, then to region 0, which removes the journal it came from, and region 1 is retired. A cut at any point leaves a journal that loads with the same state. A journal that is longer than a region stays in use as it is, in one region, and is converted at the first start after a full save has made it short enough.

`twoRegions` has no effect on the file backend or in a build with `FWTPM_NV_FORMAT4`.

#### Rollback counter

A HAL that sets `read_counter` and `advance_counter` keeps a counter that someone who can write the NV media cannot set back, such as an eMMC RPMB write counter or a secure element counter. `advance_counter(ctx, value)` is called with the generation of each commit once it is durable, after `commit` returns when the HAL has commit boundaries, and is always given a larger value. At start the counter is compared with the generation of the last commit record that verifies:

| Last commit | Start |
|---|---|
| equal to the counter | loads |
| one above the counter | loads and advances the counter: the power was cut between the commit and the advance |
| below the counter, or more than one above | fails, and the journal is kept as it is |

A journal that was put back, or whose newest commit was made to read as a cut one by clearing bits in its tag or length, is behind the counter and does not load. When `advance_counter` fails the change is saved and the command succeeds, but no further NV change is written until the counter has moved: the next change tries the advance again first and reports `TPM_RC_NV_UNAVAILABLE` while it still fails, so the journal is never more than one commit ahead of the counter. Until then the last change can still be rolled back, and after a reset `TPM2_Startup`, which writes NV, fails. Blank media start a new journal from the counter, so an erased journal gives a TPM with new seeds and none of the earlier state. The counter moves once per NV change, so a counter with few steps, such as OTP bits, runs out. Use it with `get_integrity_key`: without a key the commit records, and the generations in them, can be forged. Format 4 journals have no generation and no rollback check.

`TPM2_Startup(TPM_SU_STATE)` restores the PCRs and other state that `TPM2_Shutdown(TPM_SU_STATE)` saved in the journal, so without a counter a journal put back resumes with its old PCR values. A build with `-DFWTPM_STATE_RESUME_REQUIRES_COUNTER` refuses `TPM2_Startup(TPM_SU_STATE)` with `TPM_RC_VALUE` unless the journal is format 5 and the NV HAL sets both counter callbacks and `get_integrity_key`, and always in a format 4 build or right after a format 4 journal was converted. When the counter does not move for the resume itself, the journal from before it could be put back, so the command fails with `TPM_RC_NV_UNAVAILABLE` and can be sent again once the counter works. After a power cycle in between, only `TPM2_Startup(TPM_SU_CLEAR)` works. After a refusal with `TPM_RC_VALUE` the host sends `TPM2_Startup(TPM_SU_CLEAR)`, which resets the PCRs. It is a TPM Restart, or a TPM Reset right after a format 4 journal was converted. The default file backend has no counter, so in such a build it never resumes.

#### Format 4 journals

A HAL with one region that holds a format 4 journal from an earlier release is converted at its first start with format 5, and no state is lost:

1. The format 4 journal is loaded.
2. A format 5 image of the loaded state is written behind the end of the format 4 journal, at the first 16-byte and `G` aligned offset. No byte of the format 4 journal is written.
3. From the commit record of that image on, a start loads the image. Before it, a start loads the format 4 journal and writes the image again, behind what the cut start left on an append-only HAL.
4. Appends go to the image. The next full save erases the region and writes a format 5 journal at offset 0.

When the region has no room for the image behind the format 4 journal, a HAL with commit boundaries rewrites the region as one commit. Any other HAL keeps using the format 4 journal, in format 4, until its next full save, which writes format 5.

A build with `FWTPM_NV_FORMAT4` keeps every HAL on format 4. It does not read format 5: on a HAL that holds a format 5 journal the start fails and the journal is kept as it is. An image behind a format 4 journal is found on a HAL with an `erase` callback only; without one, the start goes on from the format 4 journal.

A release before format 5 starts with fresh seeds on such a HAL. To be able to go back to wolfTPM 4.2.0, build with `--enable-compat42` from the first start of the new release on (see [Compatibility with wolfTPM 4.2.0](building.md#compatibility-with-wolftpm-420)).

### Power loss

A power loss while the journal is being written has these effects on the next start:

| Backend | Power loss during | Result |
|---|---|---|
| File (default), except on Windows and with `FWTPM_NV_FILE_NO_ATOMIC` | an append, a full save, the first start | State kept. The start loads the state before the commit or the state after it. |
| Any HAL, format 5 | an append | State kept. The start loads the state before the append or the state after it. |
| Any HAL, format 5 | the conversion of a format 4 journal | State kept (see [Format 4 journals](#format-4-journals)). |
| HAL with `twoRegions`, format 5 | a full save, the conversion of a journal that had one region | State kept. The start loads the state before the full save or the state after it. |
| HAL with commit boundaries | a full save | State kept, when the HAL makes a commit atomic. |
| HAL with one region and without commit boundaries | a full save | The region is erased and rewritten. A partial rewrite is never loaded. The TPM starts with fresh seeds. |
| Format 4, append-only, `writeAlign` above 1 | an append | A commit whose last granule was not programmed is ignored and all previously committed state is kept. The loader then rewrites the journal to clear the torn tail, which is a full save. |
| Format 4, append-only, `writeAlign` of 1 or less | an append | A torn commit cannot be told from a tampered one. The journal is rejected and the TPM starts with fresh seeds. |
| Format 4, byte-addressable without commit boundaries, with an integrity key | an append | The trailing MAC is overwritten by the new entry before the new MAC is written, so the journal no longer verifies. The TPM starts with fresh seeds. |

The format 4 rows describe a HAL in a build with `FWTPM_NV_FORMAT4`, and the file backend on Windows and in a build with `FWTPM_NV_FILE_NO_ATOMIC`.

A full save runs on `TPM2_Shutdown`, `FWTPM_Cleanup()`, `TPM2_Clear`, `TPM2_ChangeEPS`, `TPM2_ChangePPS`, `TPM2_PCR_Allocate`, when the journal is full, when the write granule of the HAL changed, and when a format 4 append-only loader repairs a torn tail.

A power loss during an append is rolled back to the last complete commit. A command that writes several entries is several commits, so the state after a power loss can be the state between two of them.

A write that returns an error, as opposed to a power loss, does not lose state on a byte-addressable backend: the journal restores the MAC of the last commit, or aborts the commit on a HAL with commit boundaries, and returns the error.

Fresh seeds mean new primary keys, so every key and NV index created under the previous seeds is gone. A product that uses a backend where a power loss ends in fresh seeds, and must keep its TPM state, has to hold the supply up for the duration of every journal write, including the save at shutdown.

A journal on any backend holds the three hierarchy seed records. One that lacks any of them is not loaded: the file backend and a HAL with `twoRegions` treat it as damaged (see below and [Two regions](#two-regions)), and the other backends start with fresh seeds.

What a power loss costs per backend, with format 5:

| Backend | Append | Full save | Damage to the header or the first commit |
|---|---|---|---|
| File, atomic replace (format 4) | Nothing | Nothing | Kept, start fails |
| HAL with `twoRegions` (raw flash, EEPROM, OP-TEE secure storage) | At most the append | Nothing | Kept, start fails |
| HAL with commit boundaries, one region | Nothing, when the HAL makes a commit atomic | Nothing, when the HAL makes a commit atomic | Fresh seeds |
| HAL with one region, no commit boundaries | At most the append | The whole state | Fresh seeds |

On a HAL the journal is what lies before the last commit record that verifies, with or without `twoRegions`: damage behind the first commit loses the commits from there on, as a power loss in an append does.

#### File backend: atomic replace

One commit is one appended entry or one full save. The file backend builds every commit in a new file beside the journal and replaces the journal with it:

1. `<journal>.new` is created with mode 0600. An append copies the current journal into it; a full save starts it empty.
2. The entries, the header and the MAC of the commit are written to `<journal>.new`.
3. `<journal>.new` is fsynced, renamed over the journal with `rename()`, and the directory is fsynced.

`rename()` is atomic, so after a power loss the directory names either the complete old journal or the complete new one. When the directory fsync fails after the rename, the commit is in effect and the command succeeds, but a power loss can still bring the old journal back. The next commit syncs the directory before it starts and fails, with nothing written, as long as that sync fails. A `<journal>.new` that a power loss left behind is removed at the next start and is never loaded. A command that writes several entries is several commits: a power loss between them keeps the ones that were committed. `TPM2_Clear` is one of these (lockoutAuth, flags, then the full save).

The key file `<journal>.key` is created once, before the first journal is written: the key goes to `<journal>.key.new`, which is fsynced and linked to its name with `link()`, and the directory is fsynced. For the `FWTPM_NV_FILE` journal the key file is `FWTPM_NV_KEY_FILE` (`--with-fwtpm-nv-key-file`, default `FWTPM_NV_FILE ".key"`), created the same way through `FWTPM_NV_KEY_FILE.new` in its own directory. Neither file may be the other or its `.new` file, also when the names differ only in case. A start checks this, but on Windows it does not see that a directory junction or symbolic link leads to the same directory. Placing it apart lets the key have its own directory, file system and backups: a copy or backup of the journal directory then does not carry the key. The key file must belong to the effective user of the server and give no access to group or others. A journal sealed with a key does not load without it, so when `FWTPM_NV_KEY_FILE` changes, move the existing key file to the new path before the first start. On Windows or with `FWTPM_NV_FILE_NO_ATOMIC`, a start without it creates a new key and replaces the journal with a new state, which discards the seeds, keys and NV data. `link()` does not replace a key file that is there, and an existing key file is used unchanged. When servers share a key file, the first one to publish it wins and the others use its key. Before the first save after each start, the server fsyncs the key file and its directory, because an earlier start may have created the key file or it may have been moved there. The save fails when this fsync fails, except for an existing key file on a file system that is read-only or has no fsync, or in a directory that the server cannot read. Make a key file that was moved there durable before the first start. A leftover `<journal>.key.new` is removed at the next start, unless a running server holds its `flock()` lock while it creates the key file. A leftover that the server cannot open and lock has to be removed by hand before the server can create a key file. A file system without `flock()` support is used without the lock, so start servers that share a key file there one at a time. Any other lock error, such as an NFS lock service that is down, fails a start that has to create the key file.

The file system has to provide:

- `rename()` that replaces the target atomically within a directory, and `fsync()` on a file and on a directory.
- Hard links (`link()`), and read and write permission for the directory of the key file, when the server creates the key file.
- Permission to create, rename and remove files in the directory of the journal, and room for a second copy of the journal (at most `FWTPM_NV_MAX_SIZE`).

Local POSIX file systems provide these. Some network and FUSE mounts do not, and a sandbox may allow writes to the journal path only. The journal file is a new inode after every commit, so a hard link or bind mount of the file itself does not follow it.

The journal path can be up to 255 bytes long; build with a larger `FWTPM_NV_PATH_MAX` (default 256, the path with its terminator) for a longer one. By default the key file is used for a path of up to 251 bytes; a journal with a longer path has no key file and no integrity MAC. A `FWTPM_NV_KEY_FILE` set by the build can be up to 255 bytes long.

#### File backend: damaged journal

Because every commit replaces the journal as a whole, a power loss cannot leave the file backend with a journal that is there but does not load. Such a journal is damaged or was modified. `FWTPM_Init()` then returns an error, writes a message that names the file to stderr, and leaves the journal and the key file as they are. This applies when:

- the journal MAC does not verify,
- the write position in the header is outside the journal,
- one of the three hierarchy seed records is missing,
- the file is neither blank nor a journal.

A journal whose key file is missing is refused in the same way, without the message, and no new key file is created for it.

Blank media start with fresh seeds: no journal file, an empty file, or a file that reads as erased (all `0xFF`). A journal of another format version is replaced with fresh seeds, with a warning on stderr.

To reset a damaged journal deliberately, remove the journal file, or start `fwtpm_server` with `--clear`. The TPM then starts with fresh seeds. The key file can stay and is used again. Removing only the key file does not reset the TPM: the journal can no longer be verified and `FWTPM_Init()` fails. Restoring the journal and its key file from a backup also works.

#### `FWTPM_NV_FILE_NO_ATOMIC`

Build with `-DFWTPM_NV_FILE_NO_ATOMIC` for a deployment that cannot create a second file beside the journal or whose file system lacks the properties above. The file backend then writes the journal in place, with an fsync after every write, creates the key file in place, and replaces an unusable journal with fresh seeds. A power loss has the effects of the byte-addressable rows in the table. Windows builds always write in place.

#### Commit boundaries for a custom HAL

`begin` and `commit` are optional and are used when both are set and the journal is not append-only. `begin(ctx)` is called before the reads, writes and erase of one commit, and `commit(ctx, aborted)` after them. With `aborted` non-zero the commit did not complete and the media must be what they were at `begin`. `commit` returns non-zero only when the commit is not in effect and the media are what they were at `begin`; the fwTPM then rolls the change back in memory and reports the command as failed. A HAL that has made the new journal current but could not confirm it durable returns zero, because a restart would load the new journal, and fails `begin` until the journal is durable. A HAL that leaves both NULL gets every write as it comes.

#### Cost of a commit

Measured on ext4 on an NVMe SSD (Linux 7.0, Core i9-14900K) with a loop of `FWTPM_NV_SaveFlags()` for the append and of `FWTPM_NV_Save()` for the full save: mean of 200 appends (100 for the 100 KB journal) and of 50 full saves, best of three runs. One fsync took about 5 ms during the runs.

| Commit | In place (`FWTPM_NV_FILE_NO_ATOMIC`) | Atomic replace |
|---|---|---|
| Append, 5 KB journal | 20.1 ms (4 fsync) | 10.0 ms (2 fsync) |
| Append, 100 KB journal | 20.4 ms (4 fsync) | 10.2 ms (2 fsync) |
| Full save, 5 KB journal | 113.7 ms (one fsync per write) | 9.9 ms (2 fsync) |

The two fsyncs of an atomic commit are the new file and the directory. Copying the journal costs little next to them: on tmpfs, where fsync costs nothing, an append took 0.05 ms with a 5 KB journal and 0.32 ms with a 100 KB journal.

## Clock HAL

The clock HAL is optional. It supplies `get_ms()`, which returns milliseconds since boot. Register it with `FWTPM_Clock_SetHAL()` before `FWTPM_Init()`. With a clock HAL registered, dictionary attack protection self-heals over time (see [Overview](overview.md)). Without a clock HAL the TPM clock does not advance, so `TPMS_CLOCK_INFO.safe` is reported as NO and `TPMS_CLOCK_INFO.clock` as zero in `TPM2_ReadClock`, the attestation commands and `TPM2_PolicyCounterTimer`. `TPM2_ClockSet` still stores its value, which is reported once a clock HAL is registered.

## Porting Example

A bare-metal target can register SPI transport and SPI flash NV callbacks before initialization:

```c
FWTPM_CTX ctx;
int cleanupRc;
int rc;
XMEMSET(&ctx, 0, sizeof(ctx));

/* Set custom NV storage before FWTPM_Init, which loads NV state through it */
FWTPM_NV_HAL nvHal = {
    .read = spi_flash_read,
    .write = spi_flash_write,
    .ctx = &flashHandle
};
FWTPM_NV_SetHAL(&ctx, &nvHal);

/* Register a connectionless IO transport before initialization. */
FWTPM_IO_HAL ioHal = {
    .send = spi_slave_send,
    .recv = spi_slave_recv,
    .wait = spi_slave_poll,
    .accept = NULL,
    .close_conn = NULL,
    .ctx = &spiHandle
};
FWTPM_IO_SetHAL(&ctx, &ioHal);

rc = FWTPM_Init(&ctx);
if (rc == 0) {
    rc = FWTPM_IO_Init(&ctx);
    if (rc == 0) {
        rc = FWTPM_IO_ServerLoop(&ctx);  /* blocks */
        FWTPM_IO_Cleanup(&ctx);
    }
    cleanupRc = FWTPM_Cleanup(&ctx);
    if (rc == 0)
        rc = cleanupRc;
}
return rc;
```

## Available Ports

| Port | Repository | Description |
|------|-----------|-------------|
| STM32H5 | [STM32/fwtpm-stm32h5](https://github.com/wolfSSL/wolftpm-examples/tree/main/STM32/fwtpm-stm32h5) | STM32H5 Cortex-M33 with TrustZone (CMSE); internal-flash NV |
| PolarFire SoC | [Microchip/fwtpm-polarfire-miv](https://github.com/wolfSSL/wolftpm-examples/tree/main/Microchip/fwtpm-polarfire-miv) | MPFS250T; fwTPM bare-metal in M-mode on a U54 RISC-V hart (HSS AMP alongside Linux), TIS over shared L2-LIM memory |
| Zynq UltraScale+ ZCU102 | [Xilinx/fwtpm-zcu102-r5](https://github.com/wolfSSL/wolftpm-examples/tree/main/Xilinx/fwtpm-zcu102-r5) | ZynqMP MPSoC; fwTPM bare-metal on the Cortex-R5 RPU pair in lock-step, OpenAMP RPMsg client on the A53 (PetaLinux); volatile DDR NV or persistent QSPI |

## Porting Guide

To add a new platform, implement these HAL callbacks:

1. **NV Storage HAL** (`FWTPM_NV_HAL`): `read()`, `write()`, and `erase()` for persistent flash storage. Register it with `FWTPM_NV_SetHAL()` before `FWTPM_Init()`.

    The NV journal is log-structured and ends every commit with a commit record (see [Journal format 5](#journal-format-5)). On a byte-addressable HAL it writes at byte-granular offsets, behind the last commit. Internal flash and NOR are write-once and aligned to the program granularity. For those, build with `--enable-fwtpm-nv-appendonly` and set `hal.appendOnly = 1` and `hal.writeAlign = <program size>` (for example 16 on STM32H5) before `FWTPM_NV_SetHAL()`.

    Set `hal.twoRegions = 1`, with `hal.maxSize` twice the size the state needs, when the part has room for it: a full save then never erases the journal in use (see [Two regions](#two-regions)).

    The journal then writes the header only in a full save, finds its end by walking the commit records on load, pads each commit record to the program granule, and buffers a pending program granule internally. It only ever calls `write()` with `writeAlign`-aligned, forward, into-erased bytes. Your `write()` is therefore a simple flash program with no buffering or read-modify-write in the port, `erase()` erases the region (sector loop), and `read()` reads raw bytes. A programmed cell is never rewritten and a whole sector is erased only by a full save, so the header sector is not worn on every append and a torn final commit is ignored on the next load. Provide a `get_integrity_key` on `FWTPM_NV_HAL` so the commit records authenticate the journal. Setting `writeAlign <= 1` disables buffering for byte-writable NV such as EEPROM or FRAM.

2. **Clock HAL** (optional): `get_ms()` returning milliseconds since boot. Register it with `FWTPM_Clock_SetHAL()` before `FWTPM_Init()`.

3. **Entry point**: zero `FWTPM_CTX`, register the HALs, call `FWTPM_Init()`, then process TPM commands with `FWTPM_ProcessCommand()`.

See the STM32 port in wolftpm-examples for a complete reference implementation.

## See Also

- [Overview](overview.md)
- [Building](building.md)
- [Usage](usage.md)
- [Security](security.md)
- [Post-Quantum Support](post-quantum.md)
- [SPDM Responder](spdm.md)
