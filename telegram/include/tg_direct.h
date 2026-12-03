#ifndef D2K_TG_DIRECT_H
#define D2K_TG_DIRECT_H
#include <stddef.h>
#include <stdint.h>
#include <poll.h>

/* Direct-first probe for the d2k Telegram tunnel: before handing a connection
   to the WSS relay (Worker), try a plain TCP connection straight to the
   Telegram datacenter. A per-DC failure memory means a blocked DC costs one
   slow attempt, not one per connection. If the direct probe fails, the client
   is closed and it reconnects — that next connection sees the DC as "recently
   failed" and goes straight to the relay. */

#define TG_DIRECT_MAX_SESSIONS 256
#define TG_DIRECT_FAIL_MEMORY_MAX 64
#define TG_DIRECT_CLIENT_BUF 4096u     /* bytes buffered while connect() is pending */
#define TG_DIRECT_IO_BUF 16384u        /* per-direction relay buffer */

typedef struct {
    int direct_first;
    unsigned direct_timeout_ms;   /* probe deadline: first server byte must arrive */
    unsigned direct_fail_ttl_s;   /* how long a failed DC stays remembered */
    unsigned direct_mark;         /* SO_MARK to bypass the OUTPUT redirect, 0 = none */
} tg_direct_config;

/* Try to start a direct session for a freshly accepted client (fd).
   Returns 1 if handled (a session started, or the fd was closed on a rare
   resource error); returns 0 if direct is not applicable (disabled, or the DC
   is recently failed) and the caller must route the client to the relay. */
int tg_direct_start(const tg_direct_config *cfg, int client_fd,
                    const uint8_t ipv4[4], uint16_t port, uint64_t now_ms);

/* Fill pollfd entries for active direct sessions starting at `start`.
   Returns the new count. Cap is the array length. */
int tg_direct_poll_setup(struct pollfd *fds, int cap, int start);

/* Service direct sessions after poll(); `fds` carries the revents. */
void tg_direct_poll_handle(const tg_direct_config *cfg, const struct pollfd *fds,
                           uint64_t now_ms);

/* Number of active direct sessions (for diagnostics/logging). */
int tg_direct_count(void);

#endif
