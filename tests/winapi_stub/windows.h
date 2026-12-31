/* Minimal stand-in for the Windows SDK windows.h, with the SDK's types. It lets
 * the MISRA check compile the transport; it is not used on Windows. */
#ifndef WINAPI_STUB_WINDOWS_H
#define WINAPI_STUB_WINDOWS_H
#include <stdint.h>
typedef int32_t HRESULT;
#endif
