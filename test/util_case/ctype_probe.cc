/* Stand-ins for the C library tolower/toupper in the util_case test.  They count any
 * argument outside EOF and 0..255, which is undefined behavior glibc hides by mapping
 * negative chars anyway.  ASCII only: the test runs in the C locale.  This file must not
 * include <cctype>, so its definitions don't clash with the library declarations.
 */

int ctype_probe_bad_args = 0;

static bool ctype_arg_ok(int c) {
    return c == -1 || (c >= 0 && c <= 255);
}

extern "C" int tolower(int c) {
    if (!ctype_arg_ok(c)) {
        ctype_probe_bad_args++;
        return c;
    }

    return (c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c;
}

extern "C" int toupper(int c) {
    if (!ctype_arg_ok(c)) {
        ctype_probe_bad_args++;
        return c;
    }

    return (c >= 'a' && c <= 'z') ? c - 'a' + 'A' : c;
}
