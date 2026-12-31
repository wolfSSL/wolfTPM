# Agent instructions for wolfTPM

## MISRA C:2012

The client library (`src/tpm2*.c`, `src/tpm12.c`, `wolftpm/*.h`,
`hal/tpm_io.c`) is checked against MISRA C:2012 in CI. See
`docs/misra-compliance.md`.

- Never break a Mandatory rule. There is no deviation for one. In practice:
  - Initialize every local that a callee fills in.
  - Check a size before it reaches `XMEMCPY`, `XMEMSET` or `XMEMCMP`. Reject a
    negative `int`, which turns into a huge `size_t`.
  - Copy the string `getenv()` returns before calling `getenv()` again.
  - Do not call a function that has no declaration in scope.
- Fix a new finding in the code. Do not add a rule to
  `scripts/misra/deviations.json`, or raise a limit in it, unless a maintainer
  approves.
- CI also fails on these, so write new code this way:
  - Braces on every `if`, `else` and loop body, a final `else` after `else if`,
    a `default` in every `switch`, and one `break` at the end of each case.
  - An explicit comparison in a condition: `ptr != NULL`, `flags != 0`.
  - No `goto`. Put each step in `if (rc == 0) { ... }` and clean up once at the
    bottom. Give a loop at most one `break`.
  - No assignment or increment inside a larger expression.
  - No implicit conversion between signed and unsigned, or to a narrower type.
    Put `U` on an unsigned constant, and cast each operand, not the result, when
    a value has to be wider. A TCG, wolfCrypt or public enum constant may be
    stored in an integer.
  - Use every return value, or discard it with `(void)`. Discard only an error
    that cannot happen, that a later check reports, or that cleanup returns.
- Do not add a function only to satisfy a rule. Change the code or the type.
- Do not copy MISRA rule text into the repository. It is licensed. Use rule
  numbers.
- Run `scripts/misra/run.sh 2012` and `scripts/misra/run.sh 2023` before a pull
  request that touches the client library. Use cppcheck 2.13.0, as other
  versions report different findings.
