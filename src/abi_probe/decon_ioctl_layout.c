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
#define STATE_DISABLED DECON_WIN_STATE_DISABLED
#define STATE_BUFFER DECON_WIN_STATE_BUFFER
#define FORMAT_RGBA DECON_PIXEL_FORMAT_RGBA_8888
#define BLEND_NONE DECON_BLENDING_NONE
#define CMD_VSYNC S3CFB_SET_VSYNC_INT
#define CMD_POWER S3CFB_POWER_MODE
#define POWER_DOZE DISP_PWR_DOZE
#define POWER_DOZE_SUSPEND DISP_PWR_DOZE_SUSPEND
#else
#include "r800_decon_abi.h"
#define WIN struct r800_win_config
#define DATA struct r800_win_config_data
#define FRAME struct r800_frame
#define RECT struct r800_win_rect
#define DPP struct r800_dpp_params
#define CMD R800_S3CFB_WIN_CONFIG
#define MAXWIN R800_MAX_DECON_WIN
#define STATE_DISABLED R800_WIN_STATE_DISABLED
#define STATE_BUFFER R800_WIN_STATE_BUFFER
#define FORMAT_RGBA R800_FMT_RGBA_8888
#define BLEND_NONE R800_BLENDING_NONE
#define CMD_VSYNC R800_S3CFB_SET_VSYNC_INT
#define CMD_POWER R800_S3CFB_POWER_MODE
#define POWER_DOZE R800_DISP_PWR_DOZE
#define POWER_DOZE_SUSPEND R800_DISP_PWR_DOZE_SUSPEND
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
    STATE_DISABLED, STATE_BUFFER, FORMAT_RGBA, BLEND_NONE,
    (unsigned int)CMD_VSYNC, (unsigned int)CMD_POWER, POWER_DOZE, POWER_DOZE_SUSPEND,
};
