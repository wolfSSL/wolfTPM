/* Minimal stand-in for the OP-TEE client's tee_client_api.h, with its values and
 * signatures. It lets the MISRA check compile the transport; it is not used with
 * OP-TEE. */
#ifndef OPTEE_STUB_TEE_CLIENT_API_H
#define OPTEE_STUB_TEE_CLIENT_API_H
#include <stddef.h>
#include <stdint.h>
#define TEEC_NONE                  0x00000000
#define TEEC_VALUE_OUTPUT          0x00000002
#define TEEC_MEMREF_PARTIAL_INPUT  0x0000000D
#define TEEC_MEMREF_PARTIAL_OUTPUT 0x0000000E
#define TEEC_MEM_INPUT             0x00000001
#define TEEC_MEM_OUTPUT            0x00000002
#define TEEC_SUCCESS               0x00000000
#define TEEC_ERROR_TARGET_DEAD     0xFFFF3024
#define TEEC_LOGIN_PUBLIC          0x00000000
#define TEEC_PARAM_TYPES(p0, p1, p2, p3) \
    ((p0) | ((p1) << 4) | ((p2) << 8) | ((p3) << 12))
typedef uint32_t TEEC_Result;
typedef struct { int fd; } TEEC_Context;
typedef struct { TEEC_Context* ctx; uint32_t id; } TEEC_Session;
typedef struct {
    uint32_t timeLow;
    uint16_t timeMid;
    uint16_t timeHiAndVersion;
    uint8_t clockSeqAndNode[8];
} TEEC_UUID;
typedef struct {
    void* buffer;
    size_t size;
    uint32_t flags;
} TEEC_SharedMemory;
typedef struct { void* buffer; size_t size; } TEEC_TempMemoryReference;
typedef struct {
    TEEC_SharedMemory* parent;
    size_t size;
    size_t offset;
} TEEC_RegisteredMemoryReference;
typedef struct { uint32_t a; uint32_t b; } TEEC_Value;
typedef union {
    TEEC_TempMemoryReference tmpref;
    TEEC_RegisteredMemoryReference memref;
    TEEC_Value value;
} TEEC_Parameter;
typedef struct {
    uint32_t started;
    uint32_t paramTypes;
    TEEC_Parameter params[4];
} TEEC_Operation;
TEEC_Result TEEC_InitializeContext(const char* name, TEEC_Context* context);
void TEEC_FinalizeContext(TEEC_Context* context);
TEEC_Result TEEC_OpenSession(TEEC_Context* context, TEEC_Session* session,
    const TEEC_UUID* destination, uint32_t connectionMethod,
    const void* connectionData, TEEC_Operation* operation,
    uint32_t* returnOrigin);
void TEEC_CloseSession(TEEC_Session* session);
TEEC_Result TEEC_InvokeCommand(TEEC_Session* session, uint32_t commandID,
    TEEC_Operation* operation, uint32_t* returnOrigin);
TEEC_Result TEEC_AllocateSharedMemory(TEEC_Context* context,
    TEEC_SharedMemory* sharedMem);
void TEEC_ReleaseSharedMemory(TEEC_SharedMemory* sharedMemory);
#endif
