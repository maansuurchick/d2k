#ifndef D2K_TG_CONFIG_H
#define D2K_TG_CONFIG_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int enabled;
    char relay_url[512];
    char relay_secret[512];
    char identity_path[512];
    char ca_bundle[512];
    char status_path[512];
    uint16_t listen_port;
    uint16_t enroll_port;
    int worker; /* self-hosted Cloudflare Worker relay: no enrollment, no session auth */
    int direct_first;          /* try direct TCP to the DC before the relay */
    unsigned direct_timeout_ms; /* probe deadline: first DC byte must arrive */
    unsigned direct_fail_ttl_s; /* failed-DC memory TTL */
    unsigned direct_mark;        /* SO_MARK to bypass the OUTPUT redirect */
} tg_config;

typedef struct {
    char host[256];
    char path[128];
    uint16_t port;
} tg_relay_url;

/* Strictly reads only Telegram-owned keys; unknown D2K config keys are ignored. */
int tg_config_read(const char *path, tg_config *out);
int tg_relay_url_parse(const char *url, tg_relay_url *out);
void tg_config_clean(tg_config *config);

#endif
