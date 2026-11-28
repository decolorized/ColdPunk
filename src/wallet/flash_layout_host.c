// flash_layout.h on the host (tests): a board of exactly the build's size
// with the build's own table.
// SPDX-License-Identifier: MIT
#ifdef MW_HOST_BUILD

#include "flash_layout.h"

#include <stdio.h>
#include <string.h>

void mw_flash_info(mw_flash_info_t* out)
{
    if (!out) return;
    memset(out, 0, sizeof *out);
    out->board_bytes = (uint32_t)MW_FLASH_MB << 20;
    out->built_mb = MW_FLASH_MB;
    out->built_ab = MW_FLASH_AB != 0;
    out->has_ota1 = MW_FLASH_AB != 0;
    out->table = mw_layout_self();
    out->smaller_build = false;
    out->header_bytes = (uint32_t)MW_FLASH_MB << 20;
    out->header_small = false;
}

mw_err_t mw_fw_check(mw_fw_check_t* out)
{
    if (!out) return MW_ERR_INVALID_ARG;
    memset(out, 0, sizeof *out);
    snprintf(out->running, sizeof out->running, "app0");
    out->running_ok = true;
    if (MW_FLASH_AB) {
        snprintf(out->other, sizeof out->other, "app1");
        out->other_state = MW_FW_SLOT_EMPTY;
    } else {
        out->other_state = MW_FW_SLOT_NONE;
    }
    memset(out->elf_sha, '0', 64);
    return MW_OK;
}

uint32_t mw_fw_running_end(void) { return 0x10000u + 0x100000u; }
bool     mw_pt_update_available(void) { return false; }
mw_err_t mw_pt_update(void) { return MW_ERR_NOT_SUPPORTED; }

#endif  // MW_HOST_BUILD
