#!/usr/bin/env python3
"""Fix wolfcrypt/test/test.c of a wolfSSL FIPS Ready bundle so testwolfcrypt
passes with crypto callbacks.

cryptocb_test() runs the ML-KEM, ML-DSA and HKDF tests without the
PRIVATE_KEY_UNLOCK() that main() uses around them, so the module's private key
lock refuses their exports. Older bundles also expect the SLH-DSA test to reach
the callback, which the FIPS wrappers bypass. test.c is outside the FIPS
boundary. Code that is already fixed is left as it is.
"""
import re
import sys

UNLOCKED_TESTS = ("mlkem_test", "mldsa_test", "hkdf_test")


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: fips-ready-test-fix.py <path to test.c>")
    path = sys.argv[1]
    with open(path) as f:
        lines = f.read().split("\n")

    start = next((i for i, l in enumerate(lines)
                  if l.rstrip().endswith("cryptocb_test(void)")), None)
    if start is None:
        sys.exit("cryptocb_test() not found in " + path)
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")

    out = lines[:start]
    fixes = 0
    i = start
    while i <= end:
        line = lines[i]
        m = re.match(r"^(\s*)if \(ret == 0\)$", line)
        if m and i + 1 <= end and \
                re.search(r"ret = (%s)\(\);" % "|".join(UNLOCKED_TESTS),
                          lines[i + 1]) and \
                "PRIVATE_KEY_UNLOCK" not in lines[i - 1]:
            ind = m.group(1)
            out += [ind + "PRIVATE_KEY_UNLOCK();", line, lines[i + 1],
                    ind + "PRIVATE_KEY_LOCK();"]
            print("unlocked:", lines[i + 1].strip())
            fixes += 1
            i += 2
            continue
        if line.strip() == "defined(WOLFSSL_SLHDSA_PARAM_128S)" and \
                i + 1 <= end and "myCtx.exampleVar == baseline" in lines[i + 1]:
            out.append(line.replace("defined(WOLFSSL_SLHDSA_PARAM_128S)",
                "defined(WOLFSSL_SLHDSA_PARAM_128S)) && !defined(HAVE_FIPS)"))
            out[-2] = out[-2].replace("#if !defined", "#if (!defined")
            print("skipped the SLH-DSA callback check under FIPS")
            fixes += 1
            i += 1
            continue
        out.append(line)
        i += 1
    out += lines[end + 1:]

    with open(path, "w") as f:
        f.write("\n".join(out))
    print("%d change(s) to %s" % (fixes, path))


if __name__ == "__main__":
    main()
