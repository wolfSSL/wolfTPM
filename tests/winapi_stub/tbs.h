/* Minimal stand-in for the Windows SDK tbs.h, with the SDK's signatures. It lets
 * the MISRA check compile the transport; it is not used on Windows. */
#ifndef WINAPI_STUB_TBS_H
#define WINAPI_STUB_TBS_H
#include <windows.h>
typedef uint32_t TBS_RESULT;
typedef void* TBS_HCONTEXT;
#define TBS_CONTEXT_VERSION_TWO 2
#define TBS_COMMAND_LOCALITY_ZERO 0
#define TBS_COMMAND_PRIORITY_NORMAL 200
typedef struct {
    uint32_t version;
} TBS_CONTEXT_PARAMS;
typedef struct {
    uint32_t version;
    union {
        struct {
            uint32_t requestRaw : 1;
            uint32_t includeTpm12 : 1;
            uint32_t includeTpm20 : 1;
        };
        uint32_t asUINT32;
    };
} TBS_CONTEXT_PARAMS2;
TBS_RESULT Tbsi_Context_Create(const TBS_CONTEXT_PARAMS* pContextParams,
    TBS_HCONTEXT* phContext);
TBS_RESULT Tbsip_Context_Close(TBS_HCONTEXT hContext);
TBS_RESULT Tbsip_Submit_Command(TBS_HCONTEXT hContext, uint32_t locality,
    uint32_t priority, const uint8_t* pabCommand, uint32_t cbCommand,
    uint8_t* pabResult, uint32_t* pcbResult);
#endif
