#include <board_ops.h>

#define VENEER_SIZE 12u
#define FDT_BOOTCONFIG_SPLIT_ADDRESS 0x48231B04u
#define MT_DISP_GET_WIDTH_ADDRESS 0x482192ACu
#define MT_DISP_GET_HEIGHT_ADDRESS 0x482192B0u
#define VIDEO_DRAW_SCALED_ADDRESS 0x48241134u
#define VIDEO_X_ADDRESS 0x48386A94u
#define VIDEO_Y_ADDRESS 0x48386A98u

static void install_veneer(uint32_t slot, void* target) {
    WRITE32(slot + 0, 0xC004F8DFu);
    WRITE16(slot + 4, 0x4760u);
    WRITE16(slot + 6, 0xBF00u);
    WRITE32(slot + 8, (uint32_t)target | 1u);
}

static void video_puts_hook(int scale, const char* str) {
    if (!str)
        return;

    scale = 1;

    uint32_t width = ((uint32_t(*)(void))(MT_DISP_GET_WIDTH_ADDRESS | 1u))();
    uint32_t height = ((uint32_t(*)(void))(MT_DISP_GET_HEIGHT_ADDRESS | 1u))();
    uint32_t char_w = (uint32_t)scale * 8u;
    uint32_t line_h = (uint32_t)scale * 16u;
    uint32_t step_y = line_h + 2u;
    uint32_t x_base = 24u;
    uint32_t y_base = (height > 460u) ? (height - 460u) : 0u;

    if (width <= x_base + char_w || height < line_h)
        return;

    uint32_t x = *(volatile uint32_t*)VIDEO_X_ADDRESS;
    uint32_t y = *(volatile uint32_t*)VIDEO_Y_ADDRESS;
    if (x == 0u && y == 0u) {
        x = x_base;
        y = y_base;
    }

    char buf[128];
    const char* p = str;

    while (*p) {
        if (*p == '\r') {
            p++;
            continue;
        }
        if (*p == '\n') {
            x = x_base;
            y += step_y;
            if (y + line_h > height)
                y = y_base;
            p++;
            continue;
        }
        if (x + char_w > width) {
            x = x_base;
            y += step_y;
        }
        if (y + line_h > height)
            y = y_base;

        uint32_t max_chars = (width - x) / char_w;
        if (max_chars > sizeof(buf) - 1)
            max_chars = sizeof(buf) - 1;

        uint32_t n = 0;
        while (p[n] && p[n] != '\n' && p[n] != '\r' && n < max_chars) {
            buf[n] = p[n];
            n++;
        }
        buf[n] = '\0';

        if (n > 0) {
            ((void (*)(uint32_t, uint32_t, int, const char*))(VIDEO_DRAW_SCALED_ADDRESS | 1u))(
                    x, y, scale, buf);
            x += n * char_w;
            p += n;
        }

        if (*p && *p != '\n' && *p != '\r' && x + char_w > width) {
            x = x_base;
            y += step_y;
            if (y + line_h > height)
                y = y_base;
        }
    }

    *(volatile uint32_t*)VIDEO_X_ADDRESS = x;
    *(volatile uint32_t*)VIDEO_Y_ADDRESS = y;
}

static uint32_t recovery_cmdline_hook(uint32_t ramdisk_end, const char* cmdline) {
    handle_recovery_boot();
    return ((uint32_t(*)(uint32_t, const char*))(FDT_BOOTCONFIG_SPLIT_ADDRESS | 1u))(ramdisk_end,
                                                                                     cmdline);
}

static void spoof_lock_state(void) {
    uint32_t addr = 0;

    uint32_t getter = SEARCH_PATTERN(LK_START, LK_END, 0xB510, 0x4604, 0x4804, 0x4478);
    if (getter) {
        printf("Found sec_get_lock_state at 0x%08X\n", getter);
        install_veneer(getter, (void*)get_lock_state);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xE92D, 0x4FF0, 0xB087, 0x4D62);
    if (addr) {
        printf("Found fastboot command processor at 0x%08X\n", addr);
        PATCH_MEM(addr + 0xFA, 0xE00F, 0xBF00);
        NOP(addr + 0x17C, 2);
        NOP(addr + 0x188, 2);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xF47F, 0xAE6B, 0xE688, 0xF8DD);
    if (addr) {
        printf("Found load_and_verify_vbmeta at 0x%08X\n", addr);
        PATCH_MEM(addr - 0x32C, 0x451B);
        NOP(addr, 2);
        PATCH_MEM(addr + 0x72, 0x2301);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xF006, 0xF888, 0x4407, 0x2304);
    if (addr && getter) {
        printf("Found split_bootconfig call at 0x%08X\n", addr);
        install_veneer(getter + VENEER_SIZE, (void*)recovery_cmdline_hook);
        PATCH_CALL(addr, (void*)(getter + VENEER_SIZE), TARGET_THUMB);
    }

    const char* spoof_env = get_env(KAERU_ENV_BLDR_SPOOF);
    if (!spoof_env || !*spoof_env) {
        set_env(KAERU_ENV_BLDR_SPOOF, "1");
    }

    fastboot_publish("is-spoofing", is_spoofing_enabled() ? "1" : "0");
}

FASTBOOT_CMD(bldr_spoof, "oem bldr_spoof", cmd_spoof_bootloader_lock, 0);

void board_early_init(void) {
    printf("Entering early init for Xiaomi 11T\n");

    uint32_t addr = 0;

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB508, 0xF7FF, 0xFF63, 0xF3C0);
    if (addr) {
        printf("Found get_vfy_policy at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB508, 0xF7FF, 0xFF5D, 0xF000);
    if (addr) {
        printf("Found get_dl_policy at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    }

    uint32_t ccci = SEARCH_PATTERN(LK_START, LK_END, 0xE92D, 0x41F0, 0x460A, 0x4604);
    if (ccci) {
        printf("Found ccci_ld_md_sec_ptr_hdr_verify at 0x%08X\n", ccci);
        FORCE_RETURN(ccci, 0);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xF03E, 0xF8A3, 0x6823, 0x2000);
    if (addr && ccci) {
        printf("Found env_init_done at 0x%08X\n", addr);
        install_veneer(ccci + 4, (void*)spoof_lock_state);
        PATCH_CALL(addr, (void*)(ccci + 4), TARGET_THUMB);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB530, 0x1E05, 0xB083, 0xF04F);
    if (addr) {
        printf("Found video_puts at 0x%08X\n", addr);
        install_veneer(addr, (void*)video_puts_hook);
    }
}

void board_late_init(void) {
    printf("Entering late init for Xiaomi 11T\n");

    uint32_t addr = 0;

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB530, 0xB083, 0xAB02, 0x2200);
    if (addr) {
        printf("Found dm_verity_corruption at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB508, 0x4B19, 0x4A19, 0x447B);
    if (addr) {
        printf("Found orange_state_warning at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    }
}
