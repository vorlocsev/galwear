/* Compile-only ABI table from the pinned kernel's own ioctl header.
 * No ioctl execution, allocation, or GPU job submission.
 */
#include <stddef.h>
#include "mali_kbase_ioctl.h"

#define LAYOUT(type, member) sizeof(type), _Alignof(type), offsetof(type, member)
#define IOCTL(cmd) (unsigned int)(cmd), _IOC_SIZE(cmd), _IOC_DIR(cmd)

__attribute__((used, section(".galwear_mali_abi"), aligned(4)))
const unsigned int galwear_mali_abi[] = {
    BASE_UK_VERSION_MAJOR, BASE_UK_VERSION_MINOR,
    IOCTL(KBASE_IOCTL_VERSION_CHECK),
    IOCTL(KBASE_IOCTL_SET_FLAGS),
    IOCTL(KBASE_IOCTL_GET_GPUPROPS),
    IOCTL(KBASE_IOCTL_GET_DDK_VERSION),
    IOCTL(KBASE_IOCTL_MEM_ALLOC),
    IOCTL(KBASE_IOCTL_MEM_FREE),
    IOCTL(KBASE_IOCTL_MEM_QUERY),
    IOCTL(KBASE_IOCTL_MEM_SYNC),
    IOCTL(KBASE_IOCTL_JOB_SUBMIT),
    LAYOUT(struct kbase_ioctl_version_check, minor),
    LAYOUT(struct kbase_ioctl_get_gpuprops, flags),
    LAYOUT(struct kbase_ioctl_get_ddk_version, size),
    LAYOUT(union kbase_ioctl_mem_alloc, out.gpu_va),
    LAYOUT(union kbase_ioctl_mem_query, in.query),
    LAYOUT(struct kbase_ioctl_mem_free, gpu_addr),
    LAYOUT(struct kbase_ioctl_mem_sync, type),
    LAYOUT(struct kbase_ioctl_job_submit, stride),
};
