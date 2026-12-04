#define _POSIX_C_SOURCE 200809L
#include "tg_direct.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef SO_MARK
#define SO_MARK 36
#endif

typedef struct {
    int active;
    int client_fd, direct_fd;
    uint8_t ip[4];
    uint16_t port;
    int connect_pending;       /* direct connect() not finished yet */
    int probed;                /* saw the first byte from the DC */
    uint64_t probe_deadline_ms;
    int client_poll_pos, direct_poll_pos;

    /* client -> DC: buffered while connecting, then drained */
    uint8_t to_direct[TG_DIRECT_CLIENT_BUF];
    size_t to_direct_len, to_direct_off;

    /* DC -> client: write buffer */
    uint8_t to_client[TG_DIRECT_IO_BUF];
    size_t to_client_len, to_client_off;
} dsess;

static dsess sessions[TG_DIRECT_MAX_SESSIONS];

typedef struct { uint8_t ip[4]; uint64_t failed_at_ms; } dfail;
static dfail failmem[TG_DIRECT_FAIL_MEMORY_MAX];
static int failmem_count;

static void set_nb(int fd) {
    int f = fcntl(fd, F_GETFL, 0);
    if (f >= 0) (void)fcntl(fd, F_SETFL, f | O_NONBLOCK);
}

static int dc_recently_failed(const uint8_t ip[4], uint64_t now, unsigned ttl_s) {
    uint64_t ttl_ms = (uint64_t)ttl_s * 1000u;
    for (int i = 0; i < failmem_count; i++)
        if (!memcmp(failmem[i].ip, ip, 4) && now - failmem[i].failed_at_ms < ttl_ms)
            return 1;
    return 0;
}

static void dc_mark_failed(const uint8_t ip[4], uint64_t now) {
    for (int i = 0; i < failmem_count; i++) {
        if (!memcmp(failmem[i].ip, ip, 4)) { failmem[i].failed_at_ms = now; return; }
    }
    int slot;
    if (failmem_count < TG_DIRECT_FAIL_MEMORY_MAX) {
        slot = failmem_count++;
    } else {
        slot = 0;
        for (int j = 1; j < TG_DIRECT_FAIL_MEMORY_MAX; j++)
            if (failmem[j].failed_at_ms < failmem[slot].failed_at_ms) slot = j;
    }
    memcpy(failmem[slot].ip, ip, 4);
    failmem[slot].failed_at_ms = now;
}

int tg_direct_count(void) {
    int n = 0;
    for (int i = 0; i < TG_DIRECT_MAX_SESSIONS; i++) if (sessions[i].active) n++;
    return n;
}

static void close_session(dsess *s) {
    if (s->client_fd >= 0) { close(s->client_fd); s->client_fd = -1; }
    if (s->direct_fd >= 0) { close(s->direct_fd); s->direct_fd = -1; }
    memset(s, 0, sizeof *s);
    s->client_fd = s->direct_fd = -1;
}

static void fail_session(dsess *s, uint64_t now) {
    dc_mark_failed(s->ip, now);
    close_session(s);
}

int tg_direct_start(const tg_direct_config *cfg, int client_fd,
                    const uint8_t ipv4[4], uint16_t port, uint64_t now_ms) {
    if (!cfg || !cfg->direct_first) return 0;
    if (dc_recently_failed(ipv4, now_ms, cfg->direct_fail_ttl_s)) return 0;

    int slot = -1;
    for (int i = 0; i < TG_DIRECT_MAX_SESSIONS; i++)
        if (!sessions[i].active) { slot = i; break; }
    if (slot < 0) { close(client_fd); return 1; } /* no room: drop, client reconnects */

    int dfd = socket(AF_INET, SOCK_STREAM, 0);
    if (dfd < 0) { close(client_fd); return 1; }
    if (cfg->direct_mark) {
        unsigned m = cfg->direct_mark;
        (void)setsockopt(dfd, SOL_SOCKET, SO_MARK, &m, sizeof m);
    }
    set_nb(dfd);
    int one = 1;
    (void)setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    (void)setsockopt(dfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    (void)setsockopt(client_fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    (void)setsockopt(dfd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    memcpy(&a.sin_addr, ipv4, 4);
    int conn_rc = connect(dfd, (struct sockaddr *)&a, sizeof a);
    if (conn_rc != 0 && errno != EINPROGRESS) {
        close(dfd); close(client_fd); return 1;
    }

    dsess *s = &sessions[slot];
    memset(s, 0, sizeof *s);
    s->active = 1;
    s->client_fd = client_fd;
    s->direct_fd = dfd;
    memcpy(s->ip, ipv4, 4);
    s->port = port;
    s->connect_pending = (conn_rc != 0);
    s->probed = 0;
    s->probe_deadline_ms = now_ms + cfg->direct_timeout_ms;
    s->client_poll_pos = s->direct_poll_pos = -1;
    return 1;
}

int tg_direct_poll_setup(struct pollfd *fds, int cap, int start) {
    int pos = start;
    for (int i = 0; i < TG_DIRECT_MAX_SESSIONS; i++) {
        dsess *s = &sessions[i];
        if (!s->active) continue;
        s->client_poll_pos = s->direct_poll_pos = -1;
        if (pos < cap) {
            short ev = POLLERR | POLLHUP;
            if (s->to_direct_len < TG_DIRECT_CLIENT_BUF) ev |= POLLIN;
            if (s->to_client_len > s->to_client_off) ev |= POLLOUT;
            fds[pos].fd = s->client_fd;
            fds[pos].events = ev;
            s->client_poll_pos = pos++;
        }
        if (pos < cap) {
            short ev = POLLERR | POLLHUP;
            if (s->to_client_len < TG_DIRECT_IO_BUF) ev |= POLLIN;
            if (s->connect_pending || s->to_direct_len > s->to_direct_off) ev |= POLLOUT;
            fds[pos].fd = s->direct_fd;
            fds[pos].events = ev;
            s->direct_poll_pos = pos++;
        }
    }
    return pos;
}

static void flush_to_direct(dsess *s, uint64_t now) {
    while (s->to_direct_off < s->to_direct_len) {
        ssize_t n = send(s->direct_fd, s->to_direct + s->to_direct_off,
                         s->to_direct_len - s->to_direct_off, 0);
        if (n > 0) { s->to_direct_off += (size_t)n; continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
        fail_session(s, now); return;
    }
    if (s->to_direct_off > 0) {
        size_t rem = s->to_direct_len - s->to_direct_off;
        if (rem > 0) memmove(s->to_direct, s->to_direct + s->to_direct_off, rem);
        s->to_direct_len = rem;
        s->to_direct_off = 0;
    }
}

static void flush_to_client(dsess *s) {
    while (s->to_client_off < s->to_client_len) {
        ssize_t n = send(s->client_fd, s->to_client + s->to_client_off,
                         s->to_client_len - s->to_client_off, 0);
        if (n > 0) { s->to_client_off += (size_t)n; continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
        close_session(s); return;
    }
    if (s->to_client_off > 0) {
        size_t rem = s->to_client_len - s->to_client_off;
        if (rem > 0) memmove(s->to_client, s->to_client + s->to_client_off, rem);
        s->to_client_len = rem;
        s->to_client_off = 0;
    }
}

static void service(dsess *s, short cre, short dre, uint64_t now) {
    if (!s->active) return;
    if (!s->probed && now >= s->probe_deadline_ms) { fail_session(s, now); return; }

    /* connect completion */
    if (s->connect_pending && (dre & (POLLOUT | POLLERR | POLLHUP))) {
        int err = 0; socklen_t el = sizeof err;
        if (getsockopt(s->direct_fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) {
            fail_session(s, now); return;
        }
        s->connect_pending = 0;
    }

    /* DC -> client */
    if (dre & (POLLIN | POLLERR | POLLHUP)) {
        for (;;) {
            if (s->to_client_len == TG_DIRECT_IO_BUF) break;
            ssize_t n = recv(s->direct_fd, s->to_client + s->to_client_len,
                             TG_DIRECT_IO_BUF - s->to_client_len, 0);
            if (n > 0) {
                if (!s->probed) s->probed = 1;
                s->to_client_len += (size_t)n;
                continue;
            }
            if (n == 0) { close_session(s); return; }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
            if (!s->probed) { fail_session(s, now); } else { close_session(s); }
            return;
        }
    }

    /* client -> DC */
    if (cre & (POLLIN | POLLERR | POLLHUP)) {
        for (;;) {
            if (s->to_direct_len == TG_DIRECT_CLIENT_BUF) break;
            ssize_t n = recv(s->client_fd, s->to_direct + s->to_direct_len,
                             TG_DIRECT_CLIENT_BUF - s->to_direct_len, 0);
            if (n > 0) {
                s->to_direct_len += (size_t)n;
                continue;
            }
            if (n == 0) { close_session(s); return; }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
            close_session(s);
            return;
        }
    }

    /* flush after read/connect */
    if (!s->connect_pending && s->to_direct_off < s->to_direct_len)
        flush_to_direct(s, now);
    if (s->to_client_off < s->to_client_len)
        flush_to_client(s);
}

void tg_direct_poll_handle(const tg_direct_config *cfg, const struct pollfd *fds, uint64_t now) {
    for (int i = 0; i < TG_DIRECT_MAX_SESSIONS; i++) {
        dsess *s = &sessions[i];
        if (!s->active) continue;
        short cre = s->client_poll_pos >= 0 ? fds[s->client_poll_pos].revents : 0;
        short dre = s->direct_poll_pos >= 0 ? fds[s->direct_poll_pos].revents : 0;
        service(s, cre, dre, now);
    }
    (void)cfg;
}
