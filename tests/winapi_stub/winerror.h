/* Minimal stand-in for the Windows SDK winerror.h. It lets the MISRA check
 * compile the transport; it is not used on Windows. */
#ifndef WINAPI_STUB_WINERROR_H
#define WINAPI_STUB_WINERROR_H
#include <windows.h>
#define TPM_E_COMMAND_BLOCKED ((HRESULT)0x80280400L)
#endif
