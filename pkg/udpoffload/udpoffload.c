#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

#if defined(__linux__)
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0x4000
#endif

struct GroOut {
    uint32_t src_bits;
    uint16_t port_host;
    uint16_t seg_size;
};
struct GroOutV6 {
    uint64_t src_hi;
    uint64_t src_lo;
    uint16_t port_host;
    uint16_t seg_size;
    uint32_t scope_id;
};

static void put_be64(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)(v >> 56); dst[1] = (uint8_t)(v >> 48); dst[2] = (uint8_t)(v >> 40); dst[3] = (uint8_t)(v >> 32);
    dst[4] = (uint8_t)(v >> 24); dst[5] = (uint8_t)(v >> 16); dst[6] = (uint8_t)(v >> 8); dst[7] = (uint8_t)v;
}
static uint64_t get_be64(const uint8_t *src) {
    return ((uint64_t)src[0] << 56) | ((uint64_t)src[1] << 48) | ((uint64_t)src[2] << 40) | ((uint64_t)src[3] << 32)
         | ((uint64_t)src[4] << 24) | ((uint64_t)src[5] << 16) | ((uint64_t)src[6] << 8) | (uint64_t)src[7];
}

int udpoffload_enable_gro(int fd) {
    int one = 1;
    if (setsockopt(fd, SOL_UDP, UDP_GRO, &one, sizeof one) != 0) return -errno;
    return 0;
}

static long send_gso_common(int fd, const struct sockaddr *sa, socklen_t salen, const uint8_t *data, size_t len, uint16_t seg_size) {
    if (seg_size == 0 || len < (size_t)seg_size || len > 60000) return -EINVAL;
    struct iovec iov;
    iov.iov_base = (void *)data;
    iov.iov_len = len;
    union {
        struct cmsghdr hdr;
        unsigned char storage[64];
    } control;
    memset(&control, 0, sizeof control);
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_name = (void *)sa;
    m.msg_namelen = salen;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = control.storage;
    m.msg_controllen = CMSG_SPACE(sizeof(uint16_t));
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_UDP;
    c->cmsg_type = UDP_SEGMENT;
    c->cmsg_len = CMSG_LEN(sizeof(uint16_t));
    memcpy(CMSG_DATA(c), &seg_size, sizeof seg_size);
    ssize_t n;
    do { n = sendmsg(fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT); } while (n < 0 && errno == EINTR);
    if (n < 0) return -errno;
    return (long)n;
}

long udpoffload_send_gso_v4(int fd, uint32_t addr_bits, uint16_t port_host, const uint8_t *data, size_t len, uint16_t seg_size) {
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port_host);
    dst.sin_addr.s_addr = htonl(addr_bits);
    return send_gso_common(fd, (const struct sockaddr *)&dst, sizeof dst, data, len, seg_size);
}

long udpoffload_send_gso_v6(int fd, uint64_t addr_hi, uint64_t addr_lo, uint16_t port_host, uint32_t scope_id, const uint8_t *data, size_t len, uint16_t seg_size) {
    struct sockaddr_in6 dst;
    memset(&dst, 0, sizeof dst);
    dst.sin6_family = AF_INET6;
    dst.sin6_port = htons(port_host);
    put_be64(&dst.sin6_addr.s6_addr[0], addr_hi);
    put_be64(&dst.sin6_addr.s6_addr[8], addr_lo);
    dst.sin6_scope_id = scope_id;
    return send_gso_common(fd, (const struct sockaddr *)&dst, sizeof dst, data, len, seg_size);
}

static long recv_gro_common(int fd, uint8_t *buf, size_t cap, void *out, int want_family) {
    struct sockaddr_storage src;
    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len = cap;
    union {
        struct cmsghdr hdr;
        unsigned char storage[256];
    } control;
    struct msghdr m;
    ssize_t n;
    for (;;) {
        memset(&src, 0, sizeof src);
        memset(&control, 0, sizeof control);
        memset(&m, 0, sizeof m);
        m.msg_name = &src;
        m.msg_namelen = sizeof src;
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = control.storage;
        m.msg_controllen = sizeof control.storage;
        n = recvmsg(fd, &m, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (n < 0) return -errno;
    if (m.msg_flags & MSG_TRUNC) return -EMSGSIZE;
    // MSG_CTRUNC or a malformed UDP_GRO cmsg means the aggregate metadata is unusable.
    // Drop this aggregate instead of delivering it as one logical datagram.
    if (m.msg_flags & MSG_CTRUNC) return -EMSGSIZE;
    uint16_t seg = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c != NULL; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO) {
            if (c->cmsg_len < CMSG_LEN(sizeof(int))) return -EMSGSIZE;
            int gso_size = 0;
            memcpy(&gso_size, CMSG_DATA(c), sizeof gso_size);
            if (gso_size <= 0 || gso_size > 65535 || (size_t)gso_size > (size_t)n) return -EMSGSIZE;
            seg = (uint16_t)gso_size;
        }
    }
    if (want_family == AF_INET) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&src;
        if (s4->sin_family != AF_INET) return -EAFNOSUPPORT;
        struct GroOut *o = (struct GroOut *)out;
        o->src_bits = ntohl(s4->sin_addr.s_addr);
        o->port_host = ntohs(s4->sin_port);
        o->seg_size = seg;
    } else {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&src;
        if (s6->sin6_family != AF_INET6) return -EAFNOSUPPORT;
        struct GroOutV6 *o = (struct GroOutV6 *)out;
        o->src_hi = get_be64(&s6->sin6_addr.s6_addr[0]);
        o->src_lo = get_be64(&s6->sin6_addr.s6_addr[8]);
        o->port_host = ntohs(s6->sin6_port);
        o->seg_size = seg;
        o->scope_id = s6->sin6_scope_id;
    }
    return (long)n;
}

long udpoffload_recv_gro_v4(int fd, uint8_t *buf, size_t cap, struct GroOut *out) {
    return recv_gro_common(fd, buf, cap, out, AF_INET);
}

long udpoffload_recv_gro_v6(int fd, uint8_t *buf, size_t cap, struct GroOutV6 *out) {
    return recv_gro_common(fd, buf, cap, out, AF_INET6);
}
#else
struct GroOut { uint32_t src_bits; uint16_t port_host; uint16_t seg_size; };
struct GroOutV6 { uint64_t src_hi; uint64_t src_lo; uint16_t port_host; uint16_t seg_size; uint32_t scope_id; };
int udpoffload_enable_gro(int fd) { (void)fd; return -ENOSYS; }
long udpoffload_send_gso_v4(int fd, uint32_t a, uint16_t p, const uint8_t *d, size_t n, uint16_t s) { (void)fd;(void)a;(void)p;(void)d;(void)n;(void)s; return -ENOSYS; }
long udpoffload_send_gso_v6(int fd, uint64_t a, uint64_t b, uint16_t p, uint32_t z, const uint8_t *d, size_t n, uint16_t s) { (void)fd;(void)a;(void)b;(void)p;(void)z;(void)d;(void)n;(void)s; return -ENOSYS; }
long udpoffload_recv_gro_v4(int fd, uint8_t *b, size_t c, struct GroOut *o) { (void)fd;(void)b;(void)c;(void)o; return -ENOSYS; }
long udpoffload_recv_gro_v6(int fd, uint8_t *b, size_t c, struct GroOutV6 *o) { (void)fd;(void)b;(void)c;(void)o; return -ENOSYS; }
#endif
