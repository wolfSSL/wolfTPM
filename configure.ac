# wolftpm
# Copyright (C) 2025 wolfSSL Inc.
# All right reserved.

AC_COPYRIGHT([Copyright (C) 2014-2026 wolfSSL Inc.])
AC_INIT([wolftpm],[5.0.0],[https://github.com/wolfssl/wolfTPM/issues],[wolftpm],[https://www.wolfssl.com])

AC_PREREQ([2.63])
AC_CONFIG_AUX_DIR([build-aux])

# The following sets CFLAGS to empty if unset on command line.
: ${CFLAGS=""}

# Test ar for the "U" option. Should be checked before the libtool macros.
xxx_ar_flags=$(ar --help 2>&1)
AS_CASE([$xxx_ar_flags],[*'use actual timestamps and uids/gids'*],[: ${AR_FLAGS="Ucru"}])

# Checks for programs.
AC_PROG_CC
AM_PROG_CC_C_O
AC_CANONICAL_HOST
AC_CANONICAL_TARGET
AC_CONFIG_MACRO_DIR([m4])


AM_INIT_AUTOMAKE([1.11 -Wall -Werror -Wno-portability foreign tar-ustar subdir-objects no-define color-tests])

AC_ARG_PROGRAM

AC_CONFIG_HEADERS([src/config.h])

WOLFTPM_LIBRARY_VERSION=19:0:0
#                        | | |
#                 +------+ | +---+
#                 |        |     |
#                current:revision:age
#                 |        |     |
#                 |        |     +- increment if source code has changed
#                 |        |        set to zero if [current] or [revision] is incremented
#                 |        +- increment if interfaces have been added
#                 |           set to zero if [current] is incremented
#                 +- increment if interfaces have been removed or changed
AC_SUBST([WOLFTPM_LIBRARY_VERSION])


LT_PREREQ([2.2])
LT_INIT([disable-static], [win32-dll])
LT_LANG([C])

gl_VISIBILITY
AS_IF([test -n "$CFLAG_VISIBILITY"],
      [AM_CPPFLAGS="$AM_CPPFLAGS $CFLAG_VISIBILITY"
       CPPFLAGS="$CPPFLAGS $CFLAG_VISIBILITY"])

# silent
m4_ifdef([AM_SILENT_RULES], [AM_SILENT_RULES([yes])])

# Checks for header files.
AC_CHECK_SIZEOF([long long], 8)
AC_CHECK_SIZEOF([long], 4)

# Check headers/libs
AC_CHECK_HEADERS([netdb.h])
AC_CHECK_FUNCS([gethostbyname getaddrinfo gettimeofday inet_ntoa memset socket getpid])
AC_CHECK_LIB([network],[socket])

# Thread local storage
AX_TLS([thread_ls_on=yes],[thread_ls_on=no])
AS_IF([test "x$thread_ls_on" = "xyes"],[AM_CFLAGS="$AM_CFLAGS -DHAVE_THREAD_LS"])

# DEBUG
DEBUG_CFLAGS="-g -O0 -DDEBUG_WOLFTPM"

# Optimizations
OPTIMIZE_CFLAGS="-O2"

AX_DEBUG
AS_IF([test "x$ax_enable_debug" != "xno"],
      [AM_CFLAGS="$DEBUG_CFLAGS $AM_CFLAGS -DDEBUG"],
      [AM_CFLAGS="$AM_CFLAGS $OPTIMIZE_CFLAGS -DNDEBUG"])


AX_PTHREAD([
    AC_DEFINE([HAVE_PTHREAD], [1], [Define if you have POSIX threads libraries and header files.])
    # If AX_PTHREAD is adding -Qunused-arguments, need to prepend with
    # -Xcompiler libtool will use it. Newer versions of clang don't need
    # the -Q flag when using pthreads.
    AS_CASE([$PTHREAD_CFLAGS],[-Qunused-arguments*],[PTHREAD_CFLAGS="-Xcompiler $PTHREAD_CFLAGS"])
    AM_CFLAGS="$AM_CFLAGS $PTHREAD_CFLAGS"])


# Checks for typedefs, structures, and compiler characteristics.
if test "$ac_cv_sizeof_long" = "8"; then
   AM_CFLAGS="$AM_CFLAGS -DSIZEOF_LONG=8"
else
    if test "$ac_cv_sizeof_long_long" = "8"; then
        AM_CFLAGS="$AM_CFLAGS -DSIZEOF_LONG_LONG=8"
    fi
fi

# Verbose Logging
if test "x$ax_enable_debug" = "xverbose" || test "x$ax_enable_debug" = "xio"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_DEBUG_VERBOSE"
fi
# IO Logging
if test "x$ax_enable_debug" = "xio"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_DEBUG_IO"
fi


# Examples
AC_ARG_ENABLE([examples],
    [AS_HELP_STRING([--enable-examples],[Enable Examples (default: enabled)])],
    [ ENABLED_EXAMPLES=$enableval ],
    [ ENABLED_EXAMPLES=yes ]
    )


# Wrapper
AC_ARG_ENABLE([wrapper],
    [AS_HELP_STRING([--enable-wrapper],[Enable wrapper code (default: enabled)])],
    [ ENABLED_WRAPPER=$enableval ],
    [ ENABLED_WRAPPER=yes ]
    )

if test "$ENABLED_WRAPPER" = "no"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM2_NO_WRAPPER"
fi


# wolfSSL/wolfCrypt
AC_MSG_CHECKING([for wolfSSL/wolfCrypt
])
if test "x$prefix" = "xNONE"
then
    wcpath=$ac_default_prefix
else
    wcpath=$prefix
fi
AC_MSG_NOTICE([prefix ${prefix}])
WOLFSSL_URL="https://www.wolfssl.com/download.html"
AC_ARG_WITH(wolfcrypt,
  [AS_HELP_STRING([--with-wolfcrypt=PATH], [PATH to wolfssl install (default /usr/local)])],
  [
    if test "x$withval" != "xno" ; then
      if test -d "${withval}/lib" && test -d "${withval}/include"; then
        wcpath=${withval}
      else
        AC_MSG_ERROR([wolfCrypt path error (${withval}): missing lib and include])
      fi
    fi
  ]
)

AC_ARG_ENABLE([wolfcrypt],
    [AS_HELP_STRING([--enable-wolfcrypt],[Enable wolfCrypt hooks for RNG, Auth Sessions and Parameter encryption (default: enabled)])],
    [ ENABLED_WOLFCRYPT=$enableval ],
    [ ENABLED_WOLFCRYPT=yes ]
    )

if test "x$ENABLED_WOLFCRYPT" = "xyes"
then
    LIBS="$LIBS -lwolfssl"
    LDFLAGS="$LDFLAGS -L${wcpath}/lib"
    CPPFLAGS="$CPPFLAGS -I${wcpath}/include"

    # Use AC_LINK_IFELSE with proper headers so the probe works under both C
    # and C++ (CC=g++). AC_CHECK_LIB synthesizes a bare declaration that gets
    # name-mangled by C++ and fails to link against libwolfssl's C symbols.
    AC_LINK_IFELSE([AC_LANG_PROGRAM(
        [[#include <wolfssl/options.h>
          #include <wolfssl/wolfcrypt/wc_port.h>]],
        [[wolfCrypt_Init();]])],
        [],
        [AC_MSG_ERROR([WolfSSL library not found. You can get it from $WOLFSSL_URL
        If its already installed, specify its path using --with-wolfcrypt=/dir or --prefix=/dir])])
else
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM2_NO_WOLFCRYPT"
fi
AC_MSG_NOTICE([wolfCrypt path: ${wcpath}])

# Shorthand that names the transport with the CMake WOLFTPM_INTERFACE values.
# Each value turns on the matching --enable-<option>, which still works alone.
AC_ARG_ENABLE([transport],
    [AS_HELP_STRING([--enable-transport=TYPE],[Shorthand for one transport option: auto, swtpm, devtpm, winapi, optee, pikeos, user, spi, i2c or mmio. Each acts exactly like the matching --enable-<type> option, user is --enable-usertransport (default: auto)])],
    [ ENABLED_TRANSPORT=$enableval ],
    [ ENABLED_TRANSPORT=auto ]
    )

case "$ENABLED_TRANSPORT" in
    auto|no) _wt_transport= ;;
    swtpm|devtpm|winapi|optee|pikeos|spi|i2c|mmio)
            _wt_transport=$ENABLED_TRANSPORT ;;
    user)   _wt_transport=usertransport ;;
    *)      AC_MSG_ERROR([Unknown --enable-transport=$ENABLED_TRANSPORT; use auto, swtpm, devtpm, winapi, optee, pikeos, user, spi, i2c or mmio]) ;;
esac

if test -n "$_wt_transport"
then
    eval "_wt_transport_val=\$enable_$_wt_transport"
    if test "x$_wt_transport_val" = "xno"
    then
        AC_MSG_ERROR([--enable-transport=$ENABLED_TRANSPORT conflicts with --disable-$_wt_transport])
    fi
    # Keep a value given directly, such as --enable-swtpm=uart
    test -n "$_wt_transport_val" || eval "enable_$_wt_transport=yes"
fi


# SPI transport — this is the default when no other bus is selected.
# The flag itself is an intent signal (so hardware-builds can say
# --enable-spi explicitly); no macro is needed since the SPI HAL is
# compiled whenever WOLFTPM_I2C isn't set.
AC_ARG_ENABLE([spi],
    [AS_HELP_STRING([--enable-spi],[Intent signal for SPI hardware build. SPI is the default transport when --enable-i2c is not set; this flag adds no compile-time macro but disables the auto-enabled swTPM/fwTPM defaults. (default: not set)])],
    [ ENABLED_SPI=$enableval ],
    [ ENABLED_SPI=no ]
    )

# I2C Support
AC_ARG_ENABLE([i2c],
    [AS_HELP_STRING([--enable-i2c],[Enable I2C TPM Support (default: disabled)])],
    [ ENABLED_I2C=$enableval ],
    [ ENABLED_I2C=no ]
    )

if test "x$ENABLED_SPI" = "xyes" && test "x$ENABLED_I2C" = "xyes"
then
    AC_MSG_ERROR([Cannot enable both --enable-spi and --enable-i2c])
fi

if test "x$ENABLED_I2C" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_I2C"
fi

# Memory-mapped I/O
AC_ARG_ENABLE([mmio],
    [AS_HELP_STRING([--enable-mmio],[Enable built-in MMIO callbacks (default: disabled)])],
    [ ENABLED_MMIO=$enableval ],
    [ ENABLED_MMIO=no ]
    )

if test "x$ENABLED_MMIO" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_MMIO"
fi

# Advanced IO
AC_ARG_ENABLE([advio],
    [AS_HELP_STRING([--enable-advio],[Enable Advanced IO (default: disabled)])],
    [ ENABLED_ADVIO=$enableval ],
    [ ENABLED_ADVIO=no ]
    )

if test "x$ENABLED_ADVIO" = "xyes" || test "x$ENABLED_I2C" = "xyes" || test "x$ENABLED_MMIO" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_ADV_IO"
fi


# Linux kernel TPM device Support
AC_ARG_ENABLE([devtpm],
    [AS_HELP_STRING([--enable-devtpm],[Enable use of TPM through the Linux kernel driver (default: disabled)])],
    [ ENABLED_DEVTPM=$enableval ],
    [ ENABLED_DEVTPM=no ]
    )

if test "x$ENABLED_DEVTPM" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_LINUX_DEV"
fi

# PikeOS TPM driver through the vm_open/vm_read/vm_write file provider
AC_ARG_ENABLE([pikeos],
    [AS_HELP_STRING([--enable-pikeos],[Enable use of TPM through the PikeOS driver file provider (default: disabled)])],
    [ ENABLED_PIKEOS=$enableval ],
    [ ENABLED_PIKEOS=no ]
    )

if test "x$ENABLED_PIKEOS" = "xyes"
then
    if test "x$ENABLED_DEVTPM" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both pikeos and devtpm])
    fi
    if test "x$enable_winapi" = "xyes" || test "x$enable_wintbs" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both pikeos and the Windows TBS API])
    fi
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_PIKEOS"
fi

# Application-supplied command transport through the TPM2_Init IO callback
AC_ARG_ENABLE([usertransport],
    [AS_HELP_STRING([--enable-usertransport],[Enable an application-supplied TPM command transport (default: disabled)])],
    [ ENABLED_USERTRANSPORT=$enableval ],
    [ ENABLED_USERTRANSPORT=no ]
    )

if test "x$ENABLED_USERTRANSPORT" = "xyes"
then
    if test "x$ENABLED_DEVTPM" = "xyes" || test "x$ENABLED_PIKEOS" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable usertransport with devtpm or pikeos])
    fi
    if test "x$enable_winapi" = "xyes" || test "x$enable_wintbs" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both usertransport and the Windows TBS API])
    fi
    if test "x$enable_spi" = "xyes" || test "x$enable_i2c" = "xyes" || \
       test "x$enable_mmio" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable usertransport with spi, i2c or mmio])
    fi
    if test "x$ENABLED_ADVIO" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both usertransport and advio])
    fi
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_USER_TRANSPORT"
fi

# If the user explicitly picked any hardware path (vendor, bus, kernel
# driver, autodetect), don't default-enable the software TPMs — the SPI HAL
# in hal/tpm_io_linux.c is excluded when WOLFTPM_SWTPM is defined.
WOLFTPM_HW_SELECTED=no
for _wt_v in "$enable_infineon" "$enable_st" "$enable_st33" \
             "$enable_microchip" "$enable_mchp" \
             "$enable_nuvoton" "$enable_nations" "$enable_sealsq" \
             "$enable_spi" "$enable_i2c" "$enable_mmio" \
             "$enable_devtpm" "$enable_autodetect" "$enable_optee" \
             "$enable_pikeos" "$enable_winapi" "$enable_wintbs" \
             "$enable_usertransport"; do
    if test -n "$_wt_v" && test "x$_wt_v" != "xno"; then
        WOLFTPM_HW_SELECTED=yes
    fi
done

# Auto-enable fwTPM + swTPM on Linux/BSD x86_64/aarch64 so `make check`
# works out of the box -- unless a hardware path was explicitly selected,
# or wolfCrypt was explicitly disabled (fwTPM requires wolfCrypt).
WOLFTPM_DEFAULT_FWTPM=no
WOLFTPM_DEFAULT_SWTPM=no
if test "x$WOLFTPM_HW_SELECTED" = "xno" && test "x$ENABLED_WOLFCRYPT" = "xyes"; then
    case $host_cpu in
        x86_64|amd64|aarch64)
            case $host_os in
                *mingw*|*cygwin*|*msys*|*win32*)
                    ;;
                *)
                    WOLFTPM_DEFAULT_FWTPM=yes
                    WOLFTPM_DEFAULT_SWTPM=yes
                    ;;
            esac
            ;;
    esac
fi

# SW TPM device Support
AC_ARG_ENABLE([swtpm],
    [AS_HELP_STRING([--enable-swtpm],[Enable use of TPM through the SW socket driver (default: enabled on Linux x86_64/aarch64, disabled elsewhere or when any --enable-<vendor>/--enable-spi/--enable-i2c/--enable-mmio/--enable-devtpm/--enable-pikeos/--enable-autodetect is explicitly set)])],
    [ ENABLED_SWTPM=$enableval ],
    [ ENABLED_SWTPM=$WOLFTPM_DEFAULT_SWTPM ]
    )

# SWTPM port configuration
SWTPM_PORT="2321"
AC_ARG_WITH([swtpm-port],
    [AS_HELP_STRING([--with-swtpm-port=PORT],[Set SWTPM socket port (default: 2321)])],
    [
        if test "x$withval" != "xno" && test "x$withval" != "xyes"; then
            SWTPM_PORT="$withval"
        fi
    ]
)

if test "x$ENABLED_SWTPM" = "xyes" || test "x$ENABLED_SWTPM" = "xuart"
then
    if test "x$ENABLED_DEVTPM" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both swtpm and devtpm])
    fi
    if test "x$ENABLED_PIKEOS" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both swtpm and pikeos])
    fi
    if test "x$ENABLED_USERTRANSPORT" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both swtpm and usertransport])
    fi

    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_SWTPM"

    # WOLFTPM_SWTPM suppresses the /dev/tpmX autodetect (see
    # WOLFTPM_LINUX_DEV_AUTODETECT in wolftpm/tpm2_types.h), so when it is
    # reached by default rather than by request, a host with a real kernel
    # TPM would silently build against the simulator. Say so.
    if test "x$WOLFTPM_DEFAULT_SWTPM" = "xyes" && test "x$enable_swtpm" = "x"; then
        AC_MSG_NOTICE([no hardware TPM interface selected: defaulting to the software TPM (swTPM) so 'make check' works without hardware.])
        AC_MSG_NOTICE([this build will NOT use /dev/tpmrm0 or /dev/tpm0. For a real TPM use --enable-autodetect, --enable-devtpm, or --enable-<vendor>.])
    fi

    if test "x$ENABLED_SWTPM" = "xuart"
    then
        AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_SWTPM_UART"
        # For UART, port is baud rate (default 115200)
        if test "x$SWTPM_PORT" = "x2321"; then
            SWTPM_PORT="115200"
        fi
        AM_CFLAGS="$AM_CFLAGS -DTPM2_SWTPM_PORT=$SWTPM_PORT"
    else
        AM_CFLAGS="$AM_CFLAGS -DTPM2_SWTPM_PORT=$SWTPM_PORT"
    fi

    # Set distcheck flag if port is not default (only when SWTPM is enabled)
    if test "x$SWTPM_PORT" != "x2321"; then
        DISTCHECK_SWTPM_PORT_FLAG="--with-swtpm-port=$SWTPM_PORT"
    else
        DISTCHECK_SWTPM_PORT_FLAG=""
    fi
else
    DISTCHECK_SWTPM_PORT_FLAG=""
fi

AC_SUBST([SWTPM_PORT])
AC_SUBST([DISTCHECK_SWTPM_PORT_FLAG])

# fwTPM as an OP-TEE trusted application, reached over libteec
AC_ARG_ENABLE([optee],
    [AS_HELP_STRING([--enable-optee],[Enable use of the wolfTPM fwTPM running as an OP-TEE trusted application, reached over libteec (default: disabled)])],
    [ ENABLED_OPTEE=$enableval ],
    [ ENABLED_OPTEE=no ]
    )

if test "x$ENABLED_OPTEE" = "xyes"
then
    if test "x$ENABLED_DEVTPM" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both optee and devtpm])
    fi
    if test "x$ENABLED_PIKEOS" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both optee and pikeos])
    fi
    if test "x$ENABLED_USERTRANSPORT" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable both optee and usertransport])
    fi
    # swtpm is the default on Linux x86_64/aarch64, which is where an OP-TEE
    # client runs, so say which flag to pass rather than just refusing.
    if test "x$ENABLED_SWTPM" = "xyes" || test "x$ENABLED_SWTPM" = "xuart"
    then
        AC_MSG_ERROR([Cannot enable both optee and swtpm; add --disable-swtpm])
    fi
    AC_CHECK_HEADER([tee_client_api.h], [],
        [AC_MSG_ERROR([--enable-optee requires tee_client_api.h from the OP-TEE client])])
    AC_CHECK_LIB([teec], [TEEC_InitializeContext], [],
        [AC_MSG_ERROR([--enable-optee requires libteec from the OP-TEE client])])
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_OPTEE"
fi
AM_CONDITIONAL([BUILD_OPTEE], [test "x$ENABLED_OPTEE" = "xyes"])

# Firmware TPM (fwTPM) - software TPM 2.0 simulator
AC_ARG_ENABLE([fwtpm],
    [AS_HELP_STRING([--enable-fwtpm],[Enable firmware TPM (fwTPM) server (default: enabled on Linux x86_64/aarch64, disabled elsewhere or when any --enable-<vendor>/--enable-spi/--enable-i2c/--enable-mmio/--enable-devtpm/--enable-pikeos/--enable-autodetect is explicitly set)])],
    [ ENABLED_FWTPM=$enableval ],
    [ ENABLED_FWTPM=$WOLFTPM_DEFAULT_FWTPM ]
    )

if test "x$ENABLED_FWTPM" = "xyes"
then
    # fwTPM requires wolfCrypt for all cryptographic operations
    if test "x$ENABLED_WOLFCRYPT" != "xyes"
    then
        AC_MSG_ERROR([fwTPM requires wolfCrypt. Do not use --disable-wolfcrypt with --enable-fwtpm.])
    fi
    # Probe wolfSSL for optional RSA features required by fwTPM's RSA key
    # paths. These aren't hard errors — ECC-only fwTPM works without them —
    # so emit warnings rather than failing configure.
    AC_MSG_CHECKING([wolfSSL for WOLFSSL_KEY_GEN (needed for RSA CreatePrimary)])
    AC_COMPILE_IFELSE([AC_LANG_SOURCE([[
        #include <wolfssl/options.h>
        #ifndef WOLFSSL_KEY_GEN
        #error WOLFSSL_KEY_GEN not defined
        #endif
        int main(void){return 0;}
    ]])],
    [AC_MSG_RESULT([yes])],
    [AC_MSG_RESULT([no])
     AC_MSG_WARN([fwTPM: wolfSSL lacks WOLFSSL_KEY_GEN — RSA CreatePrimary will fail at runtime. Rebuild wolfSSL with --enable-keygen or use --disable-fwtpm.])])
    AC_MSG_CHECKING([wolfSSL for WC_RSA_NO_PADDING (needed for RSA_Encrypt/Decrypt)])
    AC_COMPILE_IFELSE([AC_LANG_SOURCE([[
        #include <wolfssl/options.h>
        #ifndef WC_RSA_NO_PADDING
        #error WC_RSA_NO_PADDING not defined
        #endif
        int main(void){return 0;}
    ]])],
    [AC_MSG_RESULT([yes])],
    [AC_MSG_RESULT([no])
     AC_MSG_WARN([fwTPM: wolfSSL lacks WC_RSA_NO_PADDING — raw RSA operations will return TPM_RC_SCHEME. Rebuild wolfSSL with CFLAGS="-DWC_RSA_NO_PADDING".])])
    # WOLFTPM_FWTPM is added to options.h (via OPTION_FLAGS) but NOT to AM_CFLAGS.
    # It gates server-specific code in tpm2_packet.c/tpm2_param_enc.c and is set
    # as a compile flag only for the fwtpm_server target in src/fwtpm/include.am.
    if test "x$ENABLED_SWTPM" != "xyes" && test "x$ENABLED_SWTPM" != "xuart"
    then
        # TIS/shared-memory transport uses POSIX mmap/sem_open — not available
        # on Windows. Require socket transport (--enable-swtpm) on Windows.
        case $host_os in
            *mingw*|*cygwin*|*msys*|*win32*)
                AC_MSG_ERROR([fwTPM TIS/SHM transport is not supported on Windows. Use --enable-fwtpm --enable-swtpm for socket transport.])
                ;;
        esac
        AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_FWTPM_HAL -DWOLFTPM_ADV_IO"
        ENABLED_FWTPM_TIS=yes
    fi
fi

# Firmware TPM only (no client library, examples, or tests)
AC_ARG_ENABLE([fwtpm-only],
    [AS_HELP_STRING([--enable-fwtpm-only],[Build only the fwTPM server, skip client library and examples (default: disabled)])],
    [ ENABLED_FWTPM_ONLY=$enableval ],
    [ ENABLED_FWTPM_ONLY=no ]
    )

if test "x$ENABLED_FWTPM_ONLY" = "xyes"
then
    ENABLED_FWTPM=yes
    # fwTPM requires wolfCrypt for all cryptographic operations
    if test "x$ENABLED_WOLFCRYPT" != "xyes"
    then
        AC_MSG_ERROR([fwTPM requires wolfCrypt. Do not use --disable-wolfcrypt with --enable-fwtpm-only.])
    fi
    ENABLED_EXAMPLES=no
    ENABLED_WRAPPER=no
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM2_NO_WRAPPER"
    if test "x$ENABLED_SWTPM" != "xyes" && test "x$ENABLED_SWTPM" != "xuart"
    then
        AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_FWTPM_HAL -DWOLFTPM_ADV_IO"
        ENABLED_FWTPM_TIS=yes
    fi
fi

if test "x$ENABLED_USERTRANSPORT" = "xyes" && test "x$ENABLED_FWTPM_TIS" = "xyes"
then
    AC_MSG_ERROR([Cannot enable usertransport with the fwTPM TIS transport])
fi

# POSIX TIS/shared-memory consumers need the platform's semaphore link flags.
# Keep these target-scoped instead of adding them to LIBS.
FWTPM_TIS_LIBS=""
if test "x$ENABLED_FWTPM_TIS" = "xyes"
then
    fwtpm_tis_saved_LIBS="$LIBS"
    LIBS="$PTHREAD_LIBS $LIBS"
    AC_SEARCH_LIBS([sem_open], [rt pthread], [
        AS_IF([test "x$ac_cv_search_sem_open" != "xnone required"], [
            FWTPM_TIS_LIBS="$FWTPM_TIS_LIBS $ac_cv_search_sem_open"
        ])
    ], [
        AC_MSG_ERROR([fwTPM TIS transport requires POSIX sem_open])
    ])
    LIBS="$fwtpm_tis_saved_LIBS"
    FWTPM_TIS_LIBS="$PTHREAD_LIBS $FWTPM_TIS_LIBS"
fi
AC_SUBST([FWTPM_TIS_LIBS])

# Append-only NV journal for write-once flash fwTPM ports (opt-in)
AC_ARG_ENABLE([fwtpm-nv-appendonly],
    [AS_HELP_STRING([--enable-fwtpm-nv-appendonly],[Enable the append-only NV journal mode for write-once flash fwTPM ports (default: disabled)])],
    [ ENABLED_FWTPM_NV_APPENDONLY=$enableval ],
    [ ENABLED_FWTPM_NV_APPENDONLY=no ]
    )
if test "x$ENABLED_FWTPM_NV_APPENDONLY" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_FWTPM_NV_APPEND_ONLY"
fi

# fwTPM NV integrity key file of fwtpm_server
FWTPM_NV_KEY_FILE=""
AC_ARG_WITH([fwtpm-nv-key-file],
    [AS_HELP_STRING([--with-fwtpm-nv-key-file=PATH],[Set the fwtpm_server NV journal integrity key file (default: fwtpm_nv.bin.key)])],
    [
        if test "x$withval" = "x" || test "x$withval" = "xyes"; then
            AC_MSG_ERROR([--with-fwtpm-nv-key-file needs a path])
        fi
        case "$withval" in
            *[[!A-Za-z0-9_./+=@:,~-]]*)
                AC_MSG_ERROR([--with-fwtpm-nv-key-file takes letters, digits and _./+=@:,~- only])
                ;;
        esac
        if test "x$withval" != "xno"; then
            FWTPM_NV_KEY_FILE="$withval"
        fi
    ]
)

# Fuzz target
AC_ARG_ENABLE([fuzz],
    [AS_HELP_STRING([--enable-fuzz],[Enable fuzz targets (default: disabled)])],
    [ ENABLED_FUZZ=$enableval ],
    [ ENABLED_FUZZ=no ]
    )
AM_CONDITIONAL([BUILD_FUZZ], [test "x$ENABLED_FUZZ" = "xyes"])

# Windows TBS device Support
AC_ARG_ENABLE([wintbs],,
    [ ENABLED_WINTBS=$enableval ],
    [ ENABLED_WINTBS=no ]
    )
AC_ARG_ENABLE([winapi],
    [AS_HELP_STRING([--enable-winapi],[Enable use of TPM through Windows driver (default: disabled)])],
    [ ENABLED_WINAPI=$enableval ],
    [ ENABLED_WINAPI=no ]
    )

if test "x$ENABLED_WINAPI" = "xyes" || test "x$ENABLED_WINTBS" = "xyes"
then
    if test "x$ENABLED_DEVTPM" = "xyes" -o "x$ENABLED_SWTPM" = "xyes"
    then
        AC_MSG_ERROR([Cannot enable swtpm or devtpm with windows API])
    fi

    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_WINAPI"
fi


# STM ST33 Support
AC_ARG_ENABLE([st33],
    [AS_HELP_STRING([--enable-st33],[Enable ST ST33 TPM Support (default: disabled)])],
    [ ENABLED_ST33=$enableval ],
    [ ENABLED_ST33=no ]
    )
AC_ARG_ENABLE([st],
    [AS_HELP_STRING([--enable-st],[Enable ST TPM Support (default: disabled)])],
    [ ENABLED_ST=$enableval ],
    [ ENABLED_ST=no ]
    )

if test "x$ENABLED_ST33" = "xyes" || test "x$ENABLED_ST" = "xyes"
then
    ENABLED_ST33=yes
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_ST33"
fi

# Optional TPM hardware reset (nRST) HAL control via Linux GPIO char device.
# Accepts an optional GPIO line number (default ST33 GPIO24 / Pi pin 18, Nuvoton GPIO4).
AC_ARG_ENABLE([hal-reset],
    [AS_HELP_STRING([--enable-hal-reset@<:@=LINE@:>@],[Enable TPM nRST reset HAL (optional GPIO line; default ST33 GPIO24, Nuvoton GPIO4) (default: disabled)])],
    [ ENABLED_HAL_RESET=$enableval ],
    [ ENABLED_HAL_RESET=no ]
    )
if test "x$ENABLED_HAL_RESET" != "xno"
then
    # The reset HAL implementation (hal/tpm_io.c) only builds for the SPI/I2C
    # example HAL, not the native kernel (/dev/tpm0) or swtpm transports, so
    # reject those combinations rather than report "yes" with no callable API.
    # Note swtpm is the default on Linux x86_64/aarch64, so the hardware reset
    # HAL requires explicitly selecting a hardware interface (--enable-spi/-i2c).
    if test "x$ENABLED_DEVTPM" = "xyes" || test "x$ENABLED_PIKEOS" = "xyes" || test "x$ENABLED_USERTRANSPORT" = "xyes" || test "x$ENABLED_SWTPM" = "xyes" || test "x$ENABLED_SWTPM" = "xuart"
    then
        AC_MSG_ERROR([--enable-hal-reset needs the SPI/I2C hardware HAL; it is not available with the swtpm simulator (default on Linux x86_64/aarch64), --enable-devtpm, --enable-pikeos or --enable-usertransport. Select a hardware interface, e.g. --enable-spi or --enable-i2c.])
    fi
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_HAL_RESET"
    case "x$ENABLED_HAL_RESET" in
        xyes) ;;
        x|x*[[!0-9]]*)
            AC_MSG_ERROR([--enable-hal-reset=LINE requires a numeric GPIO line number (e.g. --enable-hal-reset=24).]) ;;
        *) AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_RESET_LINE=$ENABLED_HAL_RESET" ;;
    esac
    ENABLED_HAL_RESET=yes
fi

# Microchip ATTPM20
AC_ARG_ENABLE([mchp],,
    [ ENABLED_MCHP=$enableval ],
    [ ENABLED_MCHP=no ]
    )
AC_ARG_ENABLE([microchip],
    [AS_HELP_STRING([--enable-microchip],[Enable Microchip ATPM2.0 Support (default: disabled)])],
    [ ENABLED_MICROCHIP=$enableval ],
    [ ENABLED_MICROCHIP=no ]
    )
if test "x$ENABLED_MCHP" = "xyes" || test "x$ENABLED_MICROCHIP" = "xyes"
then
    ENABLED_MICROCHIP=yes
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_MICROCHIP"
fi

# Nuvoton NPCT65x/NPCT75x
AC_ARG_ENABLE([nuvoton],
    [AS_HELP_STRING([--enable-nuvoton],[Enable Nuvoton NPCT65x/NPCT75x TPM Support (default: disabled)])],
    [ ENABLED_NUVOTON=$enableval ],
    [ ENABLED_NUVOTON=no ]
    )
if test "x$ENABLED_NUVOTON" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_NUVOTON"
fi

# Nations Technology NS350
AC_ARG_ENABLE([nations],
    [AS_HELP_STRING([--enable-nations],[Enable Nations Technology NS350 TPM Support (default: disabled)])],
    [ ENABLED_NATIONS=$enableval ],
    [ ENABLED_NATIONS=no ]
    )
if test "x$ENABLED_NATIONS" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_NATIONS"
fi

# SealSQ QVault TPM (post-quantum ML-DSA/ML-KEM)
AC_ARG_ENABLE([sealsq],
    [AS_HELP_STRING([--enable-sealsq],[Enable SealSQ QVault TPM Support (default: disabled)])],
    [ ENABLED_SEALSQ=$enableval ],
    [ ENABLED_SEALSQ=no ]
    )
if test "x$ENABLED_SEALSQ" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_SEALSQ"
fi

# Infineon SLB9670/SLB9672/SLB9673
AC_ARG_ENABLE([infineon],
    [AS_HELP_STRING([--enable-infineon],[Enable Infineon SLB9670/SLB9672/SLB9673/SLB9678 TPM Support (default: disabled)])],
    [ ENABLED_INFINEON=$enableval ],
    [ ENABLED_INFINEON=no ]
    )
# Set to yes for Infineon parts that speak SPDM (SLB9678). Drives the
# wolfSPDM Infineon vendor binding and the TCG auto-enable below.
ENABLED_INFINEON_SPDM=no
# Set only inside the SPDM block, so it implies both slb9678 and --enable-spdm
# and is what the Infineon-specific tests are conditioned on.
BUILD_SPDM_INFINEON=no
if test "x$ENABLED_INFINEON" != "xno"
then
    if test "x$ENABLED_INFINEON" = "xslb9670"
    then
        AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_SLB9670"
    else
        if test "x$ENABLED_INFINEON" = "xslb9673"
        then
            # slb9673 is I2C-only; reject combos that imply SPI.
            if test "x$ENABLED_SPI" = "xyes"
            then
                AC_MSG_ERROR([--enable-infineon=slb9673 is I2C-only; use --enable-i2c --enable-advio (not --enable-spi)])
            fi
            enable_i2c=yes
            AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_SLB9673"
        else
            if test "x$ENABLED_INFINEON" = "xslb9678"
            then
                # slb9678 takes SPI or I2C by a boot-time CONFIG pin and adds
                # an SPDM 1.3 secure channel (Algorithm Set B).
                AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_SLB9678"
                ENABLED_INFINEON_SPDM=yes
            else
                AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_SLB9672"
            fi
        fi
    fi
fi


# TIS / SPI Check Wait State support
AC_ARG_ENABLE([checkwaitstate],
    [AS_HELP_STRING([--enable-checkwaitstate],[Enable TIS / SPI Check Wait State support (default: depends on chip)])],
    [ ENABLED_CHECKWAITSTATE=$enableval ],
    [ ENABLED_CHECKWAITSTATE=no ]
    )


# TIS Layer Named Semaphore locking for concurrent access between processes.
AC_ARG_ENABLE([tislock],
    [AS_HELP_STRING([--enable-tislock],[TIS Layer Named Semaphore locking for concurrent access between processes. (default: disabled)])],
    [ ENABLED_TIS_LOCK=$enableval ],
    [ ENABLED_TIS_LOCK=no ]
    )
if test "x$ENABLED_TIS_LOCK" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_TIS_LOCK"
fi

# Small Stack
AC_ARG_ENABLE([smallstack],
    [AS_HELP_STRING([--enable-smallstack],[Enable Small Stack Usage (default: disabled)])],
    [ ENABLED_SMALL_STACK=$enableval ],
    [ ENABLED_SMALL_STACK=no ]
    )

if test "x$ENABLED_SMALL_STACK" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_SMALL_STACK"

    # Reduces max packet and buffer sizes where the keys the build stores
    # allow it, see WOLFTPM_SMALL_BUFFERS in wolftpm/tpm2_types.h
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_SMALL_BUFFERS"

    # If parameter encryption is not used then maximum session count is one
    if test "x$ENABLED_WOLFCRYPT" = "xno"
    then
        AM_CFLAGS="$AM_CFLAGS -DMAX_SESSION_NUM=1"
    fi
fi

# wolfTPM 4.2.0 compatibility
AC_ARG_ENABLE([compat42],
    [AS_HELP_STRING([--enable-compat42],[Keep the RSA structure sizes and the fwTPM NV state of wolfTPM 4.2.0 (default: disabled)])],
    [ ENABLED_COMPAT42=$enableval ],
    [ ENABLED_COMPAT42=no ]
    )
if test "x$ENABLED_COMPAT42" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_COMPAT_4_2"
fi

# Runtime Module Detection
AC_ARG_ENABLE([autodetect],
    [AS_HELP_STRING([--enable-autodetect],[Enable Runtime Module Detection (default: enable - when no module specified)])],
    [ ENABLED_AUTODETECT=$enableval ],
    [ ENABLED_AUTODETECT=test ]
    )

if test "x$ENABLED_AUTODETECT" = "xtest"
then
    # If a module hasn't been selected then enable auto-detection
    if test "x$ENABLED_INFINEON" = "xno" && test "x$ENABLED_MCHP" = "xno" && test "x$ENABLED_MICROCHIP" = "xno" && \
       test "x$ENABLED_ST" = "xno" && test "x$ENABLED_ST33" = "xno" && test "x$ENABLED_NUVOTON" = "xno" && \
       test "x$ENABLED_NATIONS" = "xno" && test "x$ENABLED_SEALSQ" = "xno"
    then
        ENABLED_AUTODETECT=yes
    fi
fi

if test "x$ENABLED_AUTODETECT" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_AUTODETECT"
fi


# Example HAL implementations
AC_ARG_ENABLE([hal],
    [AS_HELP_STRING([--enable-hal],[Enable example HAL interfaces (default: enabled)])],
    [ ENABLED_EXAMPLE_HAL=$enableval ],
    [ ENABLED_EXAMPLE_HAL=yes ]
    )
if test "x$ENABLED_EXAMPLE_HAL" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_EXAMPLE_HAL"
fi


# wolfHAL hardware abstraction layer
# Selects hal/tpm_io_wolfhal.c for SPI/I2C. Requires wolfHAL headers and a
# wolfHAL_board.h supplying the BOARD_* peripheral definitions.
AC_ARG_ENABLE([wolfhal],
    [AS_HELP_STRING([--enable-wolfhal],[Enable wolfHAL IO callbacks (default: disabled)])],
    [ ENABLED_WOLFHAL=$enableval ],
    [ ENABLED_WOLFHAL=no ]
    )
if test "x$ENABLED_WOLFHAL" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_WOLFHAL"
fi


# TIS / SPI Check Wait State support
# Required for all but Infineon only
if test "x$ENABLED_CHECKWAITSTATE" = "xyes" || test "x$ENABLED_AUTODETECT" = "xyes" || test "x$ENABLED_INFINEON" = "xno"
then
    ENABLED_CHECKWAITSTATE=yes
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_CHECK_WAIT_STATE"
fi


# Built-in TPM firmware upgrade support
AC_ARG_ENABLE([firmware],
    [AS_HELP_STRING([--enable-firmware],[Enable support for TPM firmware upgrades (default: enabled)])],
    [ ENABLED_FIRMWARE=$enableval ],
    [ ENABLED_FIRMWARE=yes ]
    )
if test "x$ENABLED_FIRMWARE" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_FIRMWARE_UPGRADE"
fi

# Enable support for provisioning identity keys for device and attestation
AC_ARG_ENABLE([provisioning],
    [AS_HELP_STRING([--enable-provisioning],[Enable support for Provisioning Initial Device Identity (IDevID) and Attestation Identity Keys (default: enabled)])],
    [ ENABLED_PROVISIONING=$enableval ],
    [ ENABLED_PROVISIONING=yes ]
    )
if test "x$ENABLED_PROVISIONING" = "xyes"
then
    AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_PROVISIONING"
fi

# SPDM Support
AC_ARG_ENABLE([spdm],
    [AS_HELP_STRING([--enable-spdm],[Enable SPDM support (default: disabled)])],
    [ ENABLED_SPDM=$enableval ],
    [ ENABLED_SPDM=no ]
    )

AC_ARG_WITH([wolfspdm],
    [AS_HELP_STRING([--with-wolfspdm=PATH],[DEPRECATED: Use --enable-spdm instead.])],
    [AC_MSG_ERROR([--with-wolfspdm is no longer needed. Use --enable-spdm instead.])])

# SPDM TCG Binding mode. Auto-on with --enable-spdm + (fwtpm|nuvoton|nations).
AC_ARG_ENABLE([tcg],
    [AS_HELP_STRING([--enable-tcg],[Enable SPDM TCG Binding mode (default: auto under --enable-spdm)])],
    [ ENABLED_TCG=$enableval ],
    [ ENABLED_TCG=detect ]
    )

# SPDM PSK mode. Auto-on with --enable-spdm + --enable-nations.
AC_ARG_ENABLE([psk],
    [AS_HELP_STRING([--enable-psk],[Enable SPDM PSK mode (default: auto under --enable-spdm + --enable-nations)])],
    [ ENABLED_PSK=$enableval ],
    [ ENABLED_PSK=detect ]
    )

if test "x$ENABLED_SPDM" = "xyes"
then
    if test "x$ENABLED_FWTPM_ONLY" = "xyes"; then
        AC_MSG_ERROR([--enable-spdm requires the client library (incompatible with --enable-fwtpm-only)])
    fi
    if test "x$ENABLED_USERTRANSPORT" = "xyes"; then
        AC_MSG_ERROR([--enable-spdm has no I/O path with --enable-usertransport])
    fi
    AC_DEFINE([WOLFTPM_SPDM], [1], [Enable SPDM support])
    if test ! -f "$srcdir/lib/wolfSPDM/src/spdm_context.c"; then
        AC_MSG_ERROR([--enable-spdm needs the wolfSPDM submodule: run git submodule update --init lib/wolfSPDM])
    fi
    AM_CPPFLAGS="$AM_CPPFLAGS -I\$(top_srcdir)/lib/wolfSPDM -I\$(top_srcdir)/lib/wolfSPDM/src"

    if test "x$ENABLED_TCG" = "xdetect"
    then
        if test "x$ENABLED_FWTPM" = "xyes" || \
           test "x$ENABLED_NUVOTON" = "xyes" || \
           test "x$ENABLED_NATIONS" = "xyes" || \
           test "x$ENABLED_INFINEON_SPDM" = "xyes"
        then
            ENABLED_TCG=yes
        else
            ENABLED_TCG=no
        fi
    fi

    if test "x$ENABLED_PSK" = "xdetect"
    then
        if test "x$ENABLED_NATIONS" = "xyes"
        then
            ENABLED_PSK=yes
        else
            ENABLED_PSK=no
        fi
    fi

    if test "x$ENABLED_TCG" = "xyes"
    then
        AC_DEFINE([WOLFTPM_SPDM_TCG], [1], [Enable SPDM TCG Binding mode])
        AC_DEFINE([WOLFSPDM_TCG], [1], [Enable the TCG binding in wolfSPDM])
        AC_MSG_NOTICE([SPDM TCG Binding mode enabled])
    fi
    if test "x$ENABLED_PSK" = "xyes"
    then
        AC_DEFINE([WOLFTPM_SPDM_PSK], [1], [Enable SPDM PSK mode])
        AC_DEFINE([WOLFSPDM_PSK], [1], [Enable PSK mode in wolfSPDM])
        AC_MSG_NOTICE([SPDM PSK mode enabled])
    fi
    # The SLB9678 vendor commands live in wolfSPDM; this only turns them on.
    if test "x$ENABLED_INFINEON_SPDM" = "xyes"
    then
        AC_DEFINE([WOLFSPDM_INFINEON], [1], [Enable Infineon SLB9678 SPDM vendor commands])
        AC_MSG_NOTICE([Infineon SLB9678 SPDM vendor commands enabled])
        BUILD_SPDM_INFINEON=yes
    fi
    if test "x$ENABLED_INFINEON_SPDM" = "xyes" && test "x$ENABLED_TCG" != "xyes"
    then
        AC_MSG_ERROR([--enable-infineon=slb9678 --enable-spdm requires --enable-tcg (the SLB9678 uses the TCG SPDM Binding)])
    fi

    if test "x$ENABLED_FWTPM" = "xyes" && \
       test "x$ENABLED_TCG" != "xyes" && \
       test "x$ENABLED_PSK" != "xyes"
    then
        AC_MSG_ERROR([--enable-fwtpm --enable-spdm requires at least one of --enable-tcg or --enable-psk])
    fi

    # PSK_EXCHANGE / PSK_FINISH are carried over the TCG SPDM Binding
    # transport (tag 0x8101 / 0x8201), so a PSK build without TCG framing
    # support cannot actually send or receive PSK handshake messages.
    if test "x$ENABLED_PSK" = "xyes" && test "x$ENABLED_TCG" != "xyes"
    then
        AC_MSG_ERROR([--enable-psk requires --enable-tcg (PSK handshake uses TCG SPDM Binding framing)])
    fi

    # Vendor format adapters layer on top of the spec implementation, so
    # the spec flag must be enabled for the vendor's wire-format wrappers
    # to even make sense.
    if test "x$ENABLED_NUVOTON" = "xyes" && test "x$ENABLED_TCG" != "xyes"
    then
        AC_MSG_ERROR([--enable-nuvoton requires --enable-tcg (Nuvoton uses the TCG SPDM Binding spec)])
    fi
    if test "x$ENABLED_NATIONS" = "xyes" && test "x$ENABLED_TCG" != "xyes"
    then
        AC_MSG_ERROR([--enable-nations requires --enable-tcg (Nations uses the TCG SPDM Binding spec)])
    fi
    if test "x$ENABLED_NATIONS" = "xyes" && test "x$ENABLED_PSK" != "xyes"
    then
        AC_MSG_ERROR([--enable-nations requires --enable-psk (PSK_SET / PSK_CLR provisioning uses DSP0274 PSK)])
    fi

    # Nuvoton SPDM support (required for SPDM in wolfTPM)
    if test "x$ENABLED_NUVOTON" = "xyes"
    then
        AC_DEFINE([WOLFSPDM_NUVOTON], [1], [Enable SPDM Nuvoton TPM support])
        AC_MSG_NOTICE([Nuvoton SPDM vendor commands enabled])
    fi

    # Nations Technology SPDM support
    if test "x$ENABLED_NATIONS" = "xyes"
    then
        AC_DEFINE([WOLFSPDM_NATIONS], [1], [Enable SPDM Nations Technology support])
        AC_MSG_NOTICE([Nations Technology SPDM vendor commands enabled])
    fi

    # Responder only makes sense with fwTPM (real silicon speaks SPDM in firmware).
    if test "x$ENABLED_FWTPM" = "xyes"
    then
        AC_DEFINE([WOLFTPM_SPDM_RESPONDER], [1], [Enable SPDM responder in fwTPM])
        AC_MSG_NOTICE([SPDM responder enabled in fwtpm_server])
        ENABLED_FWTPM_SPDM=yes
        if test "x$WOLFTPM_HW_SELECTED" = "xyes"
        then
            AC_MSG_WARN([SPDM responder is enabled alongside a hardware vendor flag. The responder runs only inside fwtpm_server; real silicon ignores it.])
        fi
    fi

    if test "x$ax_enable_debug" != "xno"
    then
        AC_DEFINE([WOLFSPDM_DEBUG], [1], [SPDM: Enable debug output])
    fi
else
    if test "x$ENABLED_TCG" = "xyes" || test "x$ENABLED_PSK" = "xyes"
    then
        AC_MSG_ERROR([--enable-tcg / --enable-psk require --enable-spdm])
    fi
fi

# PQC / v1.85 enablement.
#
# Two ways to opt in:
#   --enable-v185   spec-version-named flag (kept for backward compat)
#   --enable-pqc    friendlier alias — what most users will reach for
#
# Auto-detect: if neither flag is specified AND we are building fwTPM
# with wolfCrypt enabled, probe the wolfCrypt PQC headers and auto-enable
# WOLFTPM_V185 when both ML-DSA and ML-KEM are available. The internal
# code path remains gated on WOLFTPM_V185 — these flags are entry points
# only.
AC_ARG_ENABLE([v185],
    [AS_HELP_STRING([--enable-v185],[Enable TPM 2.0 v1.85 Library Spec features: ML-DSA / ML-KEM post-quantum, sign/verify sequence and digest commands, new RCs and capability properties (default: auto-detect when --enable-fwtpm and wolfCrypt PQC are present)])],
    [ ENABLED_V185=$enableval ],
    [ ENABLED_V185=detect ]
    )
AC_ARG_ENABLE([pqc],
    [AS_HELP_STRING([--enable-pqc],[Enable the lean post-quantum subset (ML-DSA / ML-KEM only, excludes the non-PQC v1.85 spec code that --enable-v185 adds)])],
    [ ENABLED_PQC=$enableval ],
    [ ENABLED_PQC=detect ]
    )

# Per-algorithm / per-operation trimming, mirroring the wolfSSL flag syntax.
# These only take effect when PQC (or v1.85) is enabled; default is everything.
AC_ARG_ENABLE([mldsa],
    [AS_HELP_STRING([--enable-mldsa@<:@=all|sign-only|verify-only|no@:>@],[Limit wolfTPM ML-DSA support (default: all)])],
    [ ENABLED_TPM_MLDSA=$enableval ],
    [ ENABLED_TPM_MLDSA=all ]
    )
AC_ARG_ENABLE([mlkem],
    [AS_HELP_STRING([--enable-mlkem@<:@=all|enc|dec|no@:>@],[Limit wolfTPM ML-KEM support (default: all)])],
    [ ENABLED_TPM_MLKEM=$enableval ],
    [ ENABLED_TPM_MLKEM=all ]
    )
AC_ARG_ENABLE([hash-mldsa],
    [AS_HELP_STRING([--disable-hash-mldsa],[Drop pre-hash ML-DSA key support (default: enabled with ML-DSA)])],
    [ ENABLED_TPM_HASH_MLDSA=$enableval ],
    [ ENABLED_TPM_HASH_MLDSA=yes ]
    )

# Resolve the entry points into one mode: no / pqc (lean) / v185 (full).
#   --enable-v185 => full v1.85 (non-PQC spec code + PQC), also defines PQC
#   --enable-pqc  => lean PQC subset only (smaller)
# An explicit "no" on either disables. --enable-v185 wins over --enable-pqc.
ENABLED_PQC_MODE=no
if test "x$ENABLED_V185" = "xno" || test "x$ENABLED_PQC" = "xno"
then
    ENABLED_PQC_MODE=no
elif test "x$ENABLED_V185" = "xyes"
then
    ENABLED_PQC_MODE=v185
elif test "x$ENABLED_PQC" = "xyes"
then
    ENABLED_PQC_MODE=pqc
else
    # Neither flag specified — try auto-detect, but only when the natural
    # consumer (fwTPM + wolfCrypt) is being built. Without fwTPM there is
    # no v1.85 server-side handler, so silently enabling is pointless.
    if test "x$ENABLED_FWTPM" = "xyes" && \
       test "x$ENABLED_WOLFCRYPT" = "xyes"
    then
        # Probe the actual symbols, not just the headers. wolfSSL ships
        # wc_mldsa.h and wc_mlkem.h even without the implementation
        # compiled (function decls are gated behind WOLFSSL_HAVE_MLDSA /
        # HAVE_MLKEM which only get defined via wolfssl/options.h after
        # the right --enable-* flags). Include options.h first so the
        # gate is set before the header decls are parsed.
        # Probing the canonical wc_MlDsaKey_Init also doubles as a
        # wolfSSL-version probe: older wolfSSL that predates PR #10436
        # ships only <wolfssl/wolfcrypt/dilithium.h>, fails the probe,
        # and auto-detect quietly stays off (explicit opt-in below emits
        # an actionable error).
        AC_CHECK_DECL([wc_MlDsaKey_Init],
            [WOLFTPM_HAVE_MLDSA_FN=yes],
            [WOLFTPM_HAVE_MLDSA_FN=no],
            [[#include <wolfssl/options.h>
              #include <wolfssl/wolfcrypt/wc_mldsa.h>]])
        AC_CHECK_DECL([wc_MlKemKey_Init],
            [WOLFTPM_HAVE_MLKEM_FN=yes],
            [WOLFTPM_HAVE_MLKEM_FN=no],
            [[#include <wolfssl/options.h>
              #include <wolfssl/wolfcrypt/wc_mlkem.h>]])
        if test "x$WOLFTPM_HAVE_MLDSA_FN" = "xyes" && \
           test "x$WOLFTPM_HAVE_MLKEM_FN" = "xyes"
        then
            AC_MSG_NOTICE([wolfCrypt ML-DSA + ML-KEM detected; auto-enabling --enable-v185 (use --disable-v185/--disable-pqc to opt out, or --enable-pqc for the lean PQC subset)])
            ENABLED_PQC_MODE=v185
        fi
    fi
fi

# fwTPM server source is gated on WOLFTPM_V185; the lean PQC subset targets
# the client library. If building fwTPM, promote lean PQC to full v1.85.
if test "x$ENABLED_PQC_MODE" = "xpqc" && test "x$ENABLED_FWTPM" = "xyes"
then
    AC_MSG_NOTICE([fwTPM requires full v1.85; promoting --enable-pqc to --enable-v185])
    ENABLED_PQC_MODE=v185
fi

if test "x$ENABLED_PQC_MODE" != "xno"
then
    # The PQC command set is pure marshaling, so it stands on its own with
    # --disable-wolfcrypt (an embedded client driving a v1.85 TPM with no
    # host-side crypto). Only probe wolfSSL when it is actually linked --
    # otherwise no -I/-l is added and the probe would test headers this
    # build never sees.
    if test "x$ENABLED_WOLFCRYPT" = "xyes"
    then
        # Explicit opt-in: re-probe so we fail at configure time (with a
        # clear hint about wolfSSL flags) rather than deep inside the compile
        # with a cryptic error. Header existence alone is not enough -- the
        # actual functions must be declared (gated by WOLFSSL_HAVE_MLDSA /
        # HAVE_MLKEM in wolfssl/options.h). The probed symbol
        # `wc_MlDsaKey_Init` is the canonical FIPS 204 entry point introduced
        # by wolfSSL PR #10436 (post-v5.9.1-stable): wolfTPM consumes
        # <wolfssl/wolfcrypt/wc_mldsa.h> directly, so older wolfSSL that
        # only ships <wolfssl/wolfcrypt/dilithium.h> is not supported here.
        AC_CHECK_DECL([wc_MlDsaKey_Init], [],
            [AC_MSG_ERROR([--enable-v185/--enable-pqc requires wolfSSL built with --enable-mldsa (or alias --enable-dilithium), ships post-v5.9.1-stable])],
            [[#include <wolfssl/options.h>
              #include <wolfssl/wolfcrypt/wc_mldsa.h>]])
        AC_CHECK_DECL([wc_MlKemKey_Init], [],
            [AC_MSG_ERROR([--enable-v185/--enable-pqc requires wolfSSL >= v5.8.0-stable built with --enable-mlkem])],
            [[#include <wolfssl/options.h>
              #include <wolfssl/wolfcrypt/wc_mlkem.h>]])

        AC_MSG_CHECKING([wolfSSL version >= v5.8.0 for PQC])
        AC_COMPILE_IFELSE([AC_LANG_SOURCE([[
            #include <wolfssl/version.h>
            #if LIBWOLFSSL_VERSION_HEX < 0x05008000
            #error "wolfSSL < v5.8.0"
            #endif
            int main(void) { return 0; }
        ]])],
        [AC_MSG_RESULT([yes])],
        [AC_MSG_RESULT([no])
         AC_MSG_ERROR([wolfTPM PQC requires wolfSSL >= v5.8.0-stable. Please upgrade wolfSSL.])])
    else
        AC_MSG_NOTICE([--disable-wolfcrypt: PQC is command marshaling only (no host-side ML-DSA/ML-KEM)])
    fi

    if test "x$ENABLED_PQC_MODE" = "xv185"
    then
        AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_V185"
    else
        AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_PQC"
    fi

    # Per-algorithm / per-operation trimming (emit WOLFTPM_NO_* opt-outs).
    case "x$ENABLED_TPM_MLDSA" in
        xall|xyes) ;;
        xno)          AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_NO_MLDSA" ;;
        xsign-only)   AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_NO_MLDSA_VERIFY" ;;
        xverify-only) AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_NO_MLDSA_SIGN" ;;
        *) AC_MSG_ERROR([invalid --enable-mldsa=$ENABLED_TPM_MLDSA (use all|sign-only|verify-only|no)]) ;;
    esac
    case "x$ENABLED_TPM_MLKEM" in
        xall|xyes) ;;
        xno)  AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_NO_MLKEM" ;;
        xenc) AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_NO_MLKEM_DECAP" ;;
        xdec) AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_NO_MLKEM_ENCAP" ;;
        *) AC_MSG_ERROR([invalid --enable-mlkem=$ENABLED_TPM_MLKEM (use all|enc|dec|no)]) ;;
    esac
    # v1.85 is a post-quantum spec; enabling it with no PQC algorithm at all
    # is contradictory — point the user at --disable-pqc instead.
    if test "x$ENABLED_TPM_MLDSA" = "xno" && test "x$ENABLED_TPM_MLKEM" = "xno"
    then
        AC_MSG_ERROR([--enable-pqc/--enable-v185 with both --enable-mldsa=no and --enable-mlkem=no leaves no PQC algorithm; use --disable-pqc to build without post-quantum support])
    fi
    if test "x$ENABLED_TPM_HASH_MLDSA" = "xno"
    then
        AM_CFLAGS="$AM_CFLAGS -DWOLFTPM_NO_HASH_MLDSA"
    fi
fi
AM_CONDITIONAL([BUILD_V185], [test "x$ENABLED_PQC_MODE" = "xv185"])
AM_CONDITIONAL([BUILD_PQC], [test "x$ENABLED_PQC_MODE" != "xno"])

# HARDEN FLAGS
AX_HARDEN_CC_COMPILER_FLAGS

# Check for cppcheck (optional, for make cppcheck target)
AC_CHECK_PROG([CPPCHECK], [cppcheck], [cppcheck], [no])
AM_CONDITIONAL([HAVE_CPPCHECK], [test "x$CPPCHECK" != "xno"])

OPTION_FLAGS="$CFLAGS $CPPFLAGS $AM_CFLAGS"

# Add fwTPM build marker to options.h for test script detection.
# Uses WOLFTPM_FWTPM_BUILD (not WOLFTPM_FWTPM which gates server code
# in tpm2_packet.c/tpm2_param_enc.c and must only be set for the server target).
if test "x$ENABLED_FWTPM" = "xyes"; then
    OPTION_FLAGS="$OPTION_FLAGS -DWOLFTPM_FWTPM_BUILD"
fi

# The fwtpm_server simulator serves tools without a resource manager, which
# keep every ContextLoad copy loaded; give it more transient object slots
# unless the build sets its own.
FWTPM_SERVER_CFLAGS=""
case "$CFLAGS $CPPFLAGS" in
    *FWTPM_MAX_OBJECTS*) ;;
    *) FWTPM_SERVER_CFLAGS="-DFWTPM_MAX_OBJECTS=7" ;;
esac
# A string define, so it goes to this target and not to options.h
if test "x$FWTPM_NV_KEY_FILE" != "x"; then
    FWTPM_SERVER_CFLAGS="$FWTPM_SERVER_CFLAGS -DFWTPM_NV_KEY_FILE=\\\"$FWTPM_NV_KEY_FILE\\\""
fi
AC_SUBST([FWTPM_SERVER_CFLAGS])



# The following AM_CONDITIONAL statements set flags for use in the Makefiles.
AM_CONDITIONAL([HAVE_LIBWOLFSSL], [test "x$ENABLED_WOLFCRYPT" = "xyes"])
AM_CONDITIONAL([BUILD_EXAMPLES], [test "x$ENABLED_EXAMPLES" = "xyes"])
AM_CONDITIONAL([BUILD_WRAPPER], [test "x$ENABLED_WRAPPER" = "xyes"])
AM_CONDITIONAL([HAVE_LIBWOLFSSL], [test "x$ENABLED_WOLFCRYPT" = "xyes"])
AM_CONDITIONAL([BUILD_I2C], [test "x$ENABLED_I2C" = "xyes"])
AM_CONDITIONAL([BUILD_ADVIO], [test "x$ENABLED_ADVIO" = "xyes"])
AM_CONDITIONAL([BUILD_ST], [test "x$ENABLED_ST" = "xyes"])
AM_CONDITIONAL([BUILD_ST33], [test "x$ENABLED_ST33" = "xyes"])
AM_CONDITIONAL([BUILD_MICROCHIP], [test "x$ENABLED_MICROCHIP" = "xyes"])
AM_CONDITIONAL([BUILD_INFINEON], [test "x$ENABLED_INFINEON" != "xno"])
AM_CONDITIONAL([BUILD_INFINEON_SPDM], [test "x$BUILD_SPDM_INFINEON" = "xyes"])
AM_CONDITIONAL([BUILD_DEVTPM], [test "x$ENABLED_DEVTPM" = "xyes"])
AM_CONDITIONAL([BUILD_SWTPM], [test "x$ENABLED_SWTPM" = "xyes" || test "x$ENABLED_SWTPM" = "xuart"])
AM_CONDITIONAL([BUILD_SWTPM_UART], [test "x$ENABLED_SWTPM" = "xuart"])
AM_CONDITIONAL([BUILD_PIKEOS], [test "x$ENABLED_PIKEOS" = "xyes"])
AM_CONDITIONAL([BUILD_USERTRANSPORT], [test "x$ENABLED_USERTRANSPORT" = "xyes"])
AM_CONDITIONAL([BUILD_WINAPI], [test "x$ENABLED_WINAPI" = "xyes"])
AM_CONDITIONAL([BUILD_NUVOTON], [test "x$ENABLED_NUVOTON" = "xyes"])
AM_CONDITIONAL([BUILD_NATIONS], [test "x$ENABLED_NATIONS" = "xyes"])
AM_CONDITIONAL([BUILD_CHECKWAITSTATE], [test "x$ENABLED_CHECKWAITSTATE" = "xyes"])
AM_CONDITIONAL([BUILD_AUTODETECT], [test "x$ENABLED_AUTODETECT" = "xyes"])
AM_CONDITIONAL([BUILD_FIRMWARE], [test "x$ENABLED_FIRMWARE" = "xyes"])
AM_CONDITIONAL([BUILD_HAL], [test "x$ENABLED_EXAMPLE_HAL" = "xyes" || test "x$ENABLED_MMIO" = "xyes" || test "x$ENABLED_FWTPM_TIS" = "xyes"])
AM_CONDITIONAL([BUILD_SPDM], [test "x$ENABLED_SPDM" = "xyes"])
AM_CONDITIONAL([BUILD_SPDM_TCG], [test "x$ENABLED_TCG" = "xyes"])
AM_CONDITIONAL([BUILD_SPDM_PSK], [test "x$ENABLED_PSK" = "xyes"])

AM_CONDITIONAL([BUILD_FWTPM], [test "x$ENABLED_FWTPM" = "xyes"])
AM_CONDITIONAL([BUILD_FWTPM_ONLY], [test "x$ENABLED_FWTPM_ONLY" = "xyes"])
AM_CONDITIONAL([BUILD_FWTPM_TIS], [test "x$ENABLED_FWTPM_TIS" = "xyes"])
AM_CONDITIONAL([BUILD_FWTPM_SPDM], [test "x$ENABLED_FWTPM_SPDM" = "xyes"])


CREATE_HEX_VERSION
AC_SUBST([AM_CPPFLAGS])
AC_SUBST([AM_CFLAGS])
AC_SUBST([AM_LDFLAGS])
AC_SUBST([CPPCHECK])

# Tools used by the SBOM targets (see tools/sbom/sbom.am `make sbom`).  GIT is used
# only to derive SOURCE_DATE_EPOCH for reproducible SBOM output; all three are
# optional and the target reports a clear error when a required one is missing.
AC_PATH_PROG([PYTHON3], [python3])
AC_PATH_PROG([PYSPDXTOOLS], [pyspdxtools])
AC_PATH_PROG([GIT], [git])
AC_SUBST([PYTHON3])
AC_SUBST([PYSPDXTOOLS])
AC_SUBST([GIT])

# FINAL
AC_CONFIG_FILES([Makefile])
AC_CONFIG_FILES([wolftpm/version.h])
AC_CONFIG_FILES([wolftpm/options.h])

AX_CREATE_GENERIC_CONFIG
AX_AM_JOBSERVER([yes])

AC_OUTPUT

# force make clean
echo "---"
echo "Running make clean..."
make clean >/dev/null 2>&1
echo

# generate user options header
echo "---"
echo "Generating user options header..."


OPTION_FILE="wolftpm/options.h"
rm -f $OPTION_FILE

echo "/* wolftpm options.h" > $OPTION_FILE
echo " * generated from configure options" >> $OPTION_FILE
echo " *" >> $OPTION_FILE
echo " * Copyright (C) 2006-2026 wolfSSL Inc." >> $OPTION_FILE
echo " *" >> $OPTION_FILE
echo " * * This file is part of wolfTPM." >> $OPTION_FILE
echo " *" >> $OPTION_FILE
echo " */" >> $OPTION_FILE

echo "" >> $OPTION_FILE
echo "#ifndef WOLFMTPM_OPTIONS_H" >> $OPTION_FILE
echo "#define WOLFMTPM_OPTIONS_H" >> $OPTION_FILE
echo "" >> $OPTION_FILE
echo "" >> $OPTION_FILE
echo "#ifdef __cplusplus" >> $OPTION_FILE
echo "extern \"C\" {" >> $OPTION_FILE
echo "#endif" >> $OPTION_FILE
echo "" >> $OPTION_FILE

for option in $OPTION_FLAGS; do
    defonly=`echo $option | sed 's/-D//'`
    if test "$defonly" != "$option"
    then
        noequalsign=`echo $defonly | sed 's/=/ /'`
        if test "$noequalsign" = "NDEBUG" || test "$noequalsign" = "DEBUG"
        then
            echo "not outputting (N)DEBUG to $OPTION_FILE"
            continue
        fi

        # allow user to ignore system options
        ignoresys=no
        if [[[ $noequalsign == _* ]]] ;
        then
            ignoresys=yes
            echo "#ifndef WOLFSSL_OPTIONS_IGNORE_SYS" >> $OPTION_FILE
        fi

        noarg=`echo $defonly | sed 's/=.*//'`
        echo "#undef  $noarg" >> $OPTION_FILE
        echo "#define $noequalsign" >> $OPTION_FILE

        if test "$ignoresys" = "yes"
        then
            echo "#endif" >> $OPTION_FILE
        fi

        echo "" >> $OPTION_FILE
    else
        echo "option w/o begin -D is $option, not saving to $OPTION_FILE"
    fi
done

# Also capture SPDM defines from config.h (set via AC_DEFINE, not AM_CFLAGS)
grep '^#define WOLFSPDM_' src/config.h >> $OPTION_FILE 2>/dev/null || true
grep '^#define WOLFTPM_SPDM' src/config.h >> $OPTION_FILE 2>/dev/null || true

echo "" >> $OPTION_FILE
echo "#ifdef __cplusplus" >> $OPTION_FILE
echo "}" >> $OPTION_FILE
echo "#endif" >> $OPTION_FILE
echo "" >> $OPTION_FILE
echo "" >> $OPTION_FILE
echo "#endif /* WOLFMTPM_OPTIONS_H */" >> $OPTION_FILE
echo "" >> $OPTION_FILE
echo


# output config summary
echo "---"
echo "Configuration summary for $PACKAGE_NAME version $VERSION"
echo ""
echo "   * Installation prefix:       $prefix"
echo "   * System type:               $host_vendor-$host_os"
echo "   * Host CPU:                  $host_cpu"
echo "   * C Compiler:                $CC"
echo "   * C Flags:                   $CFLAGS"
echo "   * CPP Flags:                 $CPPFLAGS"
echo "   * Linker Flags:              $LDFLAGS"
echo "   * LIB Flags:                 $LIB"

echo "   * Wrappers:                  $ENABLED_WRAPPER"
echo "   * Examples:                  $ENABLED_EXAMPLES"
echo "   * wolfCrypt:                 $ENABLED_WOLFCRYPT"
echo "   * Advanced IO:               $ENABLED_ADVIO"

# SPI HAL is actually compiled when no other transport claims the bus.
# Mirror the #if guards in hal/tpm_io_linux.c so the summary reflects
# the real build state, matching how ENABLED_I2C is reported below.
SPI_ACTUAL=yes
if test "x$ENABLED_I2C" = "xyes"     || \
   test "x$ENABLED_SWTPM" = "xyes"   || test "x$ENABLED_SWTPM" = "xuart" || \
   test "x$ENABLED_DEVTPM" = "xyes"  || \
   test "x$ENABLED_PIKEOS" = "xyes"  || \
   test "x$ENABLED_USERTRANSPORT" = "xyes" || \
   test "x$ENABLED_WINAPI" = "xyes"
then
    SPI_ACTUAL=no
fi
echo "   * SPI:                       $SPI_ACTUAL"
echo "   * I2C:                       $ENABLED_I2C"
echo "   * Linux kernel TPM device:   $ENABLED_DEVTPM"
echo "   * PikeOS TPM driver:         $ENABLED_PIKEOS"
echo "   * User command transport:    $ENABLED_USERTRANSPORT"
echo "   * SWTPM:                     $ENABLED_SWTPM"
echo "   * OP-TEE fwTPM TA:           $ENABLED_OPTEE"
if test "x$ENABLED_SWTPM" = "xyes"; then
    echo "   * SWTPM Port:                 $SWTPM_PORT"
fi
echo "   * WINAPI:                    $ENABLED_WINAPI"
echo "   * TIS/SPI Check Wait State:  $ENABLED_CHECKWAITSTATE"
echo "   * HAL Reset (nRST GPIO):     $ENABLED_HAL_RESET"
echo "   * wolfHAL IO:                $ENABLED_WOLFHAL"

echo "   * Infineon SLB967X           $ENABLED_INFINEON"
echo "   * SPDM Infineon SLB9678:     $BUILD_SPDM_INFINEON"
echo "   * STM ST33:                  $ENABLED_ST"
echo "   * Microchip ATTPM20:         $ENABLED_MICROCHIP"
echo "   * Nuvoton NPCT75x:           $ENABLED_NUVOTON"
echo "   * Nations Tech NS350:        $ENABLED_NATIONS"
echo "   * SealSQ QVault TPM:         $ENABLED_SEALSQ"

echo "   * wolfTPM 4.2.0 compatible:  $ENABLED_COMPAT42"
echo "   * fwTPM Server:              $ENABLED_FWTPM"
echo "   * fwTPM Only (no client):    $ENABLED_FWTPM_ONLY"
echo "   * fwTPM TIS/SHM:             $ENABLED_FWTPM_TIS"
echo "   * Runtime Module Detection:  $ENABLED_AUTODETECT"
echo "   * Firmware Upgrade Support:  $ENABLED_FIRMWARE"
echo "   * SPDM Support:              $ENABLED_SPDM"
echo "   * Post-Quantum (v185/pqc):   $ENABLED_PQC_MODE"
if test "x$ENABLED_PQC_MODE" != "xno"
then
echo "       ML-DSA:                  $ENABLED_TPM_MLDSA"
echo "       ML-KEM:                  $ENABLED_TPM_MLKEM"
echo "       Hash-ML-DSA:             $ENABLED_TPM_HASH_MLDSA"
fi
