/* Compile twice: actual QPR2 Kbuild and ARM32 userspace. Never linked or run. */
#ifdef __KERNEL__
#include "decon.h"
#define WIN struct decon_win_config
#define DATA struct decon_win_config_data
#define FRAME struct decon_frame
#define RECT struct decon_win_rect
#define DPP struct dpp_params
#define CMD S3CFB_WIN_CONFIG
#define MAXWIN MAX_DECON_WIN
#else
#include "r800_decon_abi.h"
#define WIN struct r800_win_config
#define DATA struct r800_win_config_data
#define FRAME struct r800_frame
#define RECT struct r800_win_rect
#define DPP struct r800_dpp_params
#define CMD R800_S3CFB_WIN_CONFIG
#define MAXWIN R800_MAX_DECON_WIN
#endif
__attribute__((used, section(".galwear_decon_abi"), aligned(4)))
const unsigned int galwear_decon_abi[] = {
    (unsigned int)CMD, _IOC_SIZE(CMD), _IOC_DIR(CMD), MAXWIN,
    sizeof(WIN), __alignof__(WIN), sizeof(DATA), __alignof__(DATA),
    sizeof(FRAME), sizeof(RECT), sizeof(DPP),
    offsetof(DATA, retire_fence), offsetof(DATA, fd_odma), offsetof(DATA, config),
    offsetof(WIN, state), offsetof(WIN, fd_idma), offsetof(WIN, acq_fence),
    offsetof(WIN, rel_fence), offsetof(WIN, plane_alpha), offsetof(WIN, blending),
    offsetof(WIN, channel), offsetof(WIN, format), offsetof(WIN, dpp_parm),
    offsetof(WIN, block_area), offsetof(WIN, transparent_area), offsetof(WIN, opaque_area),
    offsetof(WIN, src), offsetof(WIN, dst), offsetof(WIN, protection), offsetof(WIN, compression),
};
