# MISRA C Compliance

CI checks the wolfTPM client library against MISRA C:2012, with Amendments 1 and 2, on every pull request. The tools report nothing against a Mandatory rule except one false positive, described below. The library breaks some Required and Advisory rules, and this page gives the reason for each.

wolfTPM does not claim full MISRA C:2012 compliance. That claim needs a review of these deviations and of the six guidelines that no tool can check. This page holds the records that MISRA Compliance:2020 asks for: the enforcement plan, the deviations and the compliance summary.

## Scope

| Item | Files |
|---|----------|
| Checked | `src/tpm2*.c`, `src/tpm12.c`, `wolftpm/*.h`, `hal/tpm_io.c`, `hal/tpm_io.h` |
| Not checked | fwTPM, the example HAL ports (`hal/tpm_io_*.c`), the examples and tests, the simulator's UART link, and the parts of shared files that only Windows, an RTOS or U-Boot compiles |
| Adopted code, not checked | wolfSSL headers, wolfSPDM |

The HAL ports show how to reach a TPM on one board or operating system, and a product can replace them with its own IO callback.

The checked build defines `WOLFTPM2_NO_HEAP`, turns debug output off, and sets no option that needs the heap. That leaves out PEM decoding, `WOLFTPM_SMALL_STACK`, and the hash, HMAC and AES callbacks of `WOLFTPM_USE_SYMMETRIC`. Only the OP-TEE transport uses the heap (D-16). The build also defines `NO_WOLFSSL_MEMORY`, so that the tools see each `XMALLOC` as a call to `malloc()`. No profile sets a few small options, such as `WOLFTPM_NO_RETRY` and `WOLFTPM_NO_STRINGS`.

CI checks ten build profiles:

| Profile | Build |
|---|----------|
| `full` | Wrapper, wolfCrypt, crypto callbacks, post-quantum, firmware update, SPDM |
| `options` | TPM 2.0 v1.85 commands, SLB9678 SPDM, SLB9670 firmware update, TIS lock, device identity keys, certificate signing callback |
| `st33i2c` | ST33 over I2C, advanced IO callback, device identity keys |
| `minimal` | TPM2 commands over the caller's own transport, with no wrapper and no wolfCrypt |
| `nocrypt` | Wrapper with no wolfCrypt |
| `devtpm` | Linux kernel driver |
| `swtpm` | TPM simulator socket, SPDM |
| `pikeos` | PikeOS driver, built against the stubs in `tests/pikeos_stub` |
| `optee` | OP-TEE client, built against the stub in `tests/optee_stub` |
| `winapi` | Windows TBS, built against the stubs in `tests/winapi_stub` |

## Checks

| Workflow | Tools | Fails on |
|---|---|---|
| `misra-2012.yml` | cppcheck 2.13.0 with its MISRA addon, CodeQL MISRA C pack 2.63.0 | A Mandatory finding, a finding with no deviation, more findings than a deviation allows, or a deviation with no finding left |
| `misra-2023.yml` | GCC strict warnings, clang-tidy | Any warning |

`misra-2023.yml` is a partial check. It does not test MISRA C:2023 rule by rule. GCC's `-Wconversion` and `-Wsign-conversion` catch an implicit narrowing or a change of sign, and clang-tidy's `cert-err33-c` catches an ignored error from the C library. The check leaves out `-Wcast-qual`, `-Wpedantic` and the clang-tidy checks that `scripts/misra/run.sh` lists.

## Enforcement plan

MISRA C:2012 with Amendments 1 and 2 has 175 guidelines.

| Checked by | Count | Guidelines |
|-----|---|--------------------|
| CodeQL and cppcheck | 126 | All the guidelines that are not in another row |
| CodeQL | 36 | 1.3, 2.1, 2.6, 5.3, 8.3, 8.13, 9.1, 12.5, 13.2, 14.3, 17.4, 17.5, 18.1, 18.2, 18.3, 18.6, 19.1, 20.6, 21.13, 21.17, 21.18, 22.1, 22.2, 22.3, 22.4, 22.6, Dir 4.2, Dir 4.3, Dir 4.4, Dir 4.5, Dir 4.6, Dir 4.7, Dir 4.8, Dir 4.10, Dir 4.11, Dir 4.12 |
| cppcheck | 5 | 4.2, 9.5, 20.3, 20.13, 20.14 |
| GCC with `-std=c99` | 2 | 1.1, Dir 2.1 |
| Manual review | 6 | Dir 1.1, Dir 3.1, Dir 4.1, Dir 4.9, Dir 4.13, Dir 4.14 |

`scripts/misra/run.sh` holds the options of each tool. The [CodeQL pack](https://github.com/github/codeql-coding-standards/tree/main/c/misra/test) and [cppcheck](https://github.com/danmar/cppcheck/tree/2.13.0/addons/test/misra) test their MISRA checks against sample violations, and `scripts/misra/test_classify.py` tests that CI fails on each kind of bad report.

## Mandatory rules

This edition has 16 Mandatory rules. In every profile, CodeQL checks all of them and cppcheck checks all but 12.5.

| Rules | Findings |
|---|---|
| 9.1, 12.5, 13.6, 17.3, 17.4, 17.6, 19.1, 21.13, 21.17, 21.19, 21.20, 22.2, 22.4, 22.5, 22.6 | None |
| 21.18 | One false positive |

CI fails on any other finding against these rules, and on a CodeQL report that leaves one of them out. A Mandatory rule cannot be recorded as a deviation.

### False positive

CodeQL reports rule 21.18 in `wolfTPM2_SetKeyTemplate_Unique`. It pairs the short names that two callers pass with the largest size the function accepts, but the function never copies more than the size the caller gives. The record lists each report and holds a hash of the function, so a new report or any edit to the function fails CI until someone reviews it.

## Deviations

A number in parentheses is the most source lines that may break the rule. CI fails on one more. A rule with no number has no limit on the count, only on the circumstances that its record gives.

`scripts/misra/deviations.json` holds these records. To find every site of a deviation, run the check below and search the reports in `misra-out/` for the rule.

### Required rules

<!-- required:begin -->
| ID | Rules | Where and why | Risk and control |
|---|------|---------------|-------------|
| D-01 | 10.1, 10.3, 10.4 | Code that uses a TPM constant, a wolfCrypt or wolfSPDM constant, `WOLFTPM2_MFG`, the wolfSSL macros `RSA_MAX_SIZE` and `mp_iszero`, or a host constant for `open()`, `sem_open()` or a socket. The TCG specification sets the names and values of the TPM constants, and public headers define them as C enums. The code stores them in fixed-width wire fields and returns them as `int`. Another type would break callers and rename the constants in the Rust bindings. | A constant may not fit its field, or may change sign. GCC's `-Wconversion` and `-Wsign-conversion` fail CI on both. CI accepts a finding only where the code uses an enumerator of `tpm2.h` or a name that this record lists in `deviations.json`, so any other conversion has to be explicit. |
| D-02 | 7.2 (4) | An array size written with `sizeof`, which CodeQL reports as a constant with no `U` suffix, and `TEEC_ERROR_TARGET_DEAD`, which the OP-TEE header defines without one. | None. `sizeof` is unsigned, and C makes the hexadecimal constant unsigned because it does not fit in an `int`. |
| D-03 | 14.4 (9), 15.6 (2) | The wolfSSL `XFREE` macro, and the `while (0)` that ends `XSLEEP_MS`. | A macro body may not act as one statement. `XFREE` is a braced block, `XSLEEP_MS` is a `do` loop, and every caller puts them in braces. |
| D-04 | 16.3 (5) | A `default` label in `tpm2.c` that follows the `TPM_RC_STR` macro, which ends in a `break`. | A case may fall through. GCC's `-Wextra` fails CI if one does. |
| D-05 | 5.1 (5), 5.5 (5) | A public `_ex` function shares its first 31 characters with the function it extends. A few names are a function in one build and a macro in another, or an old error name kept as a macro for existing callers. | A linker that reads only 31 characters would report a duplicate symbol. No build has both the function and the macro. |
| D-06 | 6.1 (7) | One-bit flags in the `word16` fields of public structs. Another type could change the struct layout. | A compiler may reject the type, which fails the build. It may also place the bits elsewhere, which is harmless because the flags never leave the process. |
| D-07 | 11.1 (1), 11.3 (11), 11.8 (13) | `WOLFTPM2_KEYBLOB` starts with the members of `WOLFTPM2_KEY`, so that it can be passed as one, and the SPDM context sits in a caller's byte buffer. Windows takes its version 2 parameters through a pointer to version 1. Some wolfTPM, wolfCrypt and callback functions take a non-const pointer to input data. A build that does not use the I/O callback discards it with `(void)`. | A callee may write to constant data, or a pointer may be misaligned. These callees only read the data, and the buffer has the alignment of the context. |
| D-08 | 2.1 (4), 14.3 (2) | Code that is live in another build configuration. | Dead code may hide a mistake. CI builds and tests the other configurations. |
| D-09 | 2.2 | A call to `TPM2_ReleaseLock()`, which is empty in a build with no lock. | None. In a build with a lock, the call releases it. CI accepts a finding only on a call to this function. |
| D-10 | 18.1 (8) | CodeQL assumes that a packet position can be any `int`. | A wrong position would reach past the packet. Positions come from the packet functions, which check each size against the space left and set an overflow flag. |
| D-11 | 18.6 (1) | `TPM2_SetActiveCtx` keeps the caller's context by design. | The pointer may outlive the context. The API requires a call to `TPM2_Cleanup` before the context goes away, and that call clears the pointer. |
| D-12 | 20.7 (7), 20.9 (14) | A macro that takes a type, variable, field or string name, where parentheses do not compile, and an `#if` on a size that another header sets. | An argument may expand in the wrong order, or an undefined name may read as 0. Each argument is a single name, and GCC's `-Wundef` fails CI on an undefined name. |
| D-13 | 21.1 (2), 21.2 (4) | The TCG specification names `_TPM_Init` and its siblings. A build that sets `XPRINTF` replaces `printf` with it. | A name may clash with one in the C library, which fails the build. |
| D-14 | 11.9 (2), 21.6 (2), 21.8 (2), 21.10 (4), 22.10 (2), Dir 4.7 (10) | The Linux device and simulator transports, the optional semaphore lock, timeout code and messages. They need the host's I/O, environment, clock and `errno`. Linux defines `SEM_FAILED` as a zero cast to a pointer. | The behavior depends on the host. A bare-metal build leaves out the transports and the lock, and sets `XTPM_GET_TIMEMS` or does without a clock. |
| D-15 | 21.15 | `XMEMCPY` moves integers to and from byte buffers without an unaligned access. | A wrong size would copy too much, or the byte order may be wrong. The size is the `sizeof` of the integer, and the packet functions swap the bytes. Mandatory rule 21.18 covers the size argument. |
| D-16 | 21.3 (3), Dir 4.12 (3) | The OP-TEE transport allocates one session context for each `TPM2_CTX`. Its types come from the OP-TEE SDK, whose header `tpm2.h` does not include. | The allocation may fail, or the memory may leak. A failure returns `MEMORY_E`, and `TPM2_Cleanup` frees the context. |
<!-- required:end -->

### Advisory rules

MISRA lets a project break an Advisory rule without a formal deviation. The library does not follow these:

<!-- advisory:begin -->
| ID | Rules | Why |
|---|----------|--------------------|
| A-01 | 2.3, 2.4, 2.5, 8.7, 20.5 | The headers carry the full set of TCG names, and the callers of the public API are outside the library. Headers use `#undef` to replace a build setting or a default. |
| A-02 | 8.9, 8.13 | House style declares variables at the top of a function. Adding `const` to a public parameter changes the API. |
| A-03 | 11.5 (20) | Callback contexts, wolfCrypt key arguments, `XMALLOC` results and generic buffers are `void*`. |
| A-04 | 12.1, 12.3 | The code relies on C precedence for common operators and declares several variables on one line. |
| A-05 | 15.5 | Functions return early on a bad argument. |
| A-06 | 17.8, 18.4 | Functions clamp their own size parameters and step through buffers with pointers. |
| A-07 | 19.2 | The TCG specification defines these unions. |
| A-08 | 1.2 (2), 20.1, 20.10 (2), Dir 4.6 | Byte swaps and symbol visibility use compiler extensions. Some headers come after the code that selects them. The library uses the wolfSSL and TCG integer types. Two macros use `#` to turn a name into its string. |
| A-09 | 5.9 (10) | The policy digests in `tpm2.h` are `static const`, so each file that includes the header has its own copy. A Windows program cannot link to data in the wolfTPM DLL without a special declaration. |
<!-- advisory:end -->

## Compliance summary

"Compliant" means that no tool reports a violation in any profile, apart from the false positive above. "Not assessed" means that the guideline still needs a manual review.

<!-- summary:begin -->
| Category | Status | Count | Guidelines |
|-----|-----|---|----------------------|
| Mandatory | Compliant | 16 | 9.1, 12.5, 13.6, 17.3, 17.4, 17.6, 19.1, 21.13, 21.17, 21.18, 21.19, 21.20, 22.2, 22.4, 22.5, 22.6 |
| Required | Compliant | 85 | 1.1, 1.3, 1.4, 3.1, 3.2, 4.1, 5.2, 5.3, 5.4, 5.6, 5.7, 5.8, 6.2, 7.1, 7.3, 7.4, 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.8, 8.10, 8.12, 8.14, 9.2, 9.3, 9.4, 9.5, 10.2, 10.6, 10.7, 10.8, 11.2, 11.6, 11.7, 12.2, 13.1, 13.2, 13.5, 14.1, 14.2, 15.2, 15.3, 15.7, 16.1, 16.2, 16.4, 16.5, 16.6, 16.7, 17.1, 17.2, 17.7, 18.2, 18.3, 18.7, 18.8, 20.2, 20.3, 20.4, 20.6, 20.8, 20.11, 20.12, 20.13, 20.14, 21.4, 21.5, 21.7, 21.9, 21.11, 21.14, 21.16, 21.21, 22.1, 22.3, 22.7, 22.8, 22.9, Dir 2.1, Dir 4.3, Dir 4.10, Dir 4.11 |
| Required | Deviations | 31 | 2.1, 2.2, 5.1, 5.5, 6.1, 7.2, 10.1, 10.3, 10.4, 11.1, 11.3, 11.8, 11.9, 14.3, 14.4, 15.6, 16.3, 18.1, 18.6, 20.7, 20.9, 21.1, 21.2, 21.3, 21.6, 21.8, 21.10, 21.15, 22.10, Dir 4.7, Dir 4.12 |
| Required | Not assessed | 4 | Dir 1.1, Dir 3.1, Dir 4.1, Dir 4.14 |
| Advisory | Compliant | 18 | 2.6, 2.7, 4.2, 8.11, 10.5, 11.4, 12.4, 13.3, 13.4, 15.1, 15.4, 17.5, 18.5, 21.12, Dir 4.2, Dir 4.4, Dir 4.5, Dir 4.8 |
| Advisory | Violations | 19 | 1.2, 2.3, 2.4, 2.5, 5.9, 8.7, 8.9, 8.13, 11.5, 12.1, 12.3, 15.5, 17.8, 18.4, 19.2, 20.1, 20.5, 20.10, Dir 4.6 |
| Advisory | Not assessed | 2 | Dir 4.9, Dir 4.13 |
<!-- summary:end -->

## Running the check

Install cppcheck 2.13.0, wolfSSL, the CodeQL bundle and the CodeQL MISRA pack. `misra-2012.yml` shows the exact versions. Then run both checks from a source tree that has not been configured:

```sh
export WOLFSSL_PREFIX=/path/to/wolfssl-install
export CODEQL_DIR=/path/to/codeql
scripts/misra/run.sh 2012
scripts/misra/run.sh 2023
```

`deviations.json` holds the English and the Japanese text. After an edit to it, update the tables on both pages:

```sh
python3 scripts/misra/classify.py --docs
```

MISRA licenses the rule text, so this page gives only the rule numbers. For the rules, see the MISRA C:2012 document.

## See Also

- [Testing](testing.md)
- [SBOM and Compliance](sbom-and-compliance.md)
