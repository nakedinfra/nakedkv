/*
 * bpf_1m_client.c — Userspace Raw-Ethernet (/dev/bpf*) TCP/RESP Load Generator
 *
 * Bypasses macOS's 158.5K kernel socket limit (kern.ipc.nmbclusters=131072)
 * by managing up to 1,000,000 real TCP 4-tuples in userspace (~16 MiB RAM)
 * and sending real Ethernet/IPv4/TCP/RESP frames directly over en0.
 *
 * Uses virtual source IPs 192.168.50.100..124 (answers ARP itself) so the
 * host macOS TCP stack never emits stray RST packets.
 *
 * Build:
 *   cc -O2 -Wall -Wextra -o tools/bpf_1m_client tools/bpf_1m_client.c
 *
 * Run (requires root for /dev/bpf*):
 *   sudo ./tools/bpf_1m_client [target_conns] [iface] [rate_per_sec]
 *   e.g.: sudo ./tools/bpf_1m_client 10000 en0 10000
 *         sudo ./tools/bpf_1m_client 1000000 en0 15000
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/bpf.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <unistd.h>

#define MAX_CONNS      1000000
#define SRC_IP_BASE    100       /* 192.168.50.100 .. .124 */
#define PORTS_PER_IP   40000     /* 10000 .. 49999 */
#define SRC_PORT_BASE  10000
#define NUM_SRC_IPS    25
#define DST_PORT       6379

#define ST_INIT        0
#define ST_SYN_SENT    1
#define ST_ESTAB       2
#define ST_AUTH_SENT   3
#define ST_AUTH_OK     4
#define ST_SET_SENT    5
#define ST_SET_OK      6
#define ST_GET_SENT    7
#define ST_GET_OK      8

#define TCP_FIN        0x01
#define TCP_SYN        0x02
#define TCP_RST        0x04
#define TCP_PSH        0x08
#define TCP_ACK        0x10

static const uint8_t DST_MAC[6] = { 0x38, 0x14, 0x28, 0x0a, 0x6d, 0x9e };
static const uint8_t SRC_MAC[6] = { 0x14, 0x98, 0x77, 0x65, 0x4f, 0x23 };
static const uint32_t DST_IP_BE = (192u) | (168u << 8) | (50u << 16) | (2u << 24);

#define DEFAULT_KEY_SPACE 262144u

static const char AUTH_CMD[] = "*3\r\n$4\r\nAUTH\r\n$1\r\n1\r\n$5\r\nt1_rw\r\n";
static uint32_t g_key_space = DEFAULT_KEY_SPACE;

static size_t format_set_cmd(char *buf, size_t cap, uint32_t kid) {
    char key[24], val[24];
    int klen = snprintf(key, sizeof(key), "x%u", kid);
    int vlen = snprintf(val, sizeof(val), "v%u", kid);
    return (size_t)snprintf(buf, cap,
        "*3\r\n$3\r\nSET\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n", klen, key, vlen, val);
}

static size_t format_get_cmd(char *buf, size_t cap, uint32_t kid) {
    char key[24];
    int klen = snprintf(key, sizeof(key), "x%u", kid);
    return (size_t)snprintf(buf, cap,
        "*2\r\n$3\r\nGET\r\n$%d\r\n%s\r\n", klen, key);
}

static size_t format_exp_get(char *buf, size_t cap, uint32_t kid) {
    char val[24];
    int vlen = snprintf(val, sizeof(val), "v%u", kid);
    return (size_t)snprintf(buf, cap, "$%d\r\n%s\r\n", vlen, val);
}

typedef struct {
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
    uint32_t last_us;
    uint8_t  state;
    uint8_t  retries;
    uint16_t pad;
} conn_t;

static conn_t *conns = NULL;
static volatile sig_atomic_t g_stop = 0;

static void on_sigint(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t now_us(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

static uint32_t cid_to_src_ip_be(uint32_t cid) {
    uint8_t last = (uint8_t)(SRC_IP_BASE + (cid / PORTS_PER_IP));
    return (192u) | (168u << 8) | (50u << 16) | ((uint32_t)last << 24);
}

static uint16_t cid_to_src_port(uint32_t cid) {
    return (uint16_t)(SRC_PORT_BASE + (cid % PORTS_PER_IP));
}

static int ip_port_to_cid(uint32_t dst_ip_be, uint16_t dst_port_host, uint32_t max_n, uint32_t *out) {
    uint8_t b0 = (uint8_t)(dst_ip_be & 0xFF);
    uint8_t b1 = (uint8_t)((dst_ip_be >> 8) & 0xFF);
    uint8_t b2 = (uint8_t)((dst_ip_be >> 16) & 0xFF);
    uint8_t b3 = (uint8_t)((dst_ip_be >> 24) & 0xFF);
    if (b0 != 192 || b1 != 168 || b2 != 50) return 0;
    if (b3 < SRC_IP_BASE || b3 >= SRC_IP_BASE + NUM_SRC_IPS) return 0;
    if (dst_port_host < SRC_PORT_BASE || dst_port_host >= SRC_PORT_BASE + PORTS_PER_IP) return 0;
    uint32_t cid = (uint32_t)(b3 - SRC_IP_BASE) * PORTS_PER_IP + (uint32_t)(dst_port_host - SRC_PORT_BASE);
    if (cid >= max_n) return 0;
    *out = cid;
    return 1;
}

static uint16_t ip_checksum(const void *buf, size_t len) {
    const uint16_t *p = (const uint16_t *)buf;
    uint32_t sum = 0;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len) {
        uint8_t last = *(const uint8_t *)p;
        sum += (uint16_t)last;
    }
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum);
}

static uint16_t tcp_checksum(uint32_t src_ip_be, uint32_t dst_ip_be, const uint8_t *tcp, size_t tcp_len) {
    uint32_t sum = 0;
    uint16_t tlen_be = htons((uint16_t)tcp_len);
    const uint16_t *sp = (const uint16_t *)&src_ip_be;
    const uint16_t *dp = (const uint16_t *)&dst_ip_be;
    sum += sp[0] + sp[1];
    sum += dp[0] + dp[1];
    sum += htons(6);
    sum += tlen_be;
    const uint16_t *tp = (const uint16_t *)tcp;
    size_t rem = tcp_len;
    while (rem > 1) {
        sum += *tp++;
        rem -= 2;
    }
    if (rem) {
        uint8_t last = *(const uint8_t *)tp;
        sum += (uint16_t)last;
    }
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum);
}

static int open_bpf(const char *ifname, unsigned int *buf_len_out) {
    char dev[32];
    int fd = -1;
    for (int i = 0; i < 64; i++) {
        snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
        fd = open(dev, O_RDWR);
        if (fd >= 0) break;
        if (errno != EBUSY) {
            perror(dev);
            return -1;
        }
    }
    if (fd < 0) {
        fprintf(stderr, "No free /dev/bpf* device (run with sudo)\n");
        return -1;
    }

    unsigned int blen = 524288;
    if (ioctl(fd, BIOCSBLEN, &blen) < 0) {
        blen = 131072;
        ioctl(fd, BIOCSBLEN, &blen);
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
        perror("BIOCSETIF");
        close(fd);
        return -1;
    }
    unsigned int one = 1, zero = 0;
    ioctl(fd, BIOCIMMEDIATE, &one);
    ioctl(fd, BIOCSHDRCMPLT, &one);
    ioctl(fd, BIOCSSEESENT, &zero);

    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    *buf_len_out = blen;
    return fd;
}

static void send_arp_reply(int fd, uint32_t target_ip_be, const uint8_t req_mac[6], uint32_t req_ip_be) {
    uint8_t pkt[42];
    memcpy(pkt + 0, req_mac, 6);
    memcpy(pkt + 6, SRC_MAC, 6);
    pkt[12] = 0x08; pkt[13] = 0x06; /* ARP */
    pkt[14] = 0x00; pkt[15] = 0x01; /* Ethernet */
    pkt[16] = 0x08; pkt[17] = 0x00; /* IPv4 */
    pkt[18] = 6; pkt[19] = 4;
    pkt[20] = 0x00; pkt[21] = 0x02; /* Reply */
    memcpy(pkt + 22, SRC_MAC, 6);
    memcpy(pkt + 28, &target_ip_be, 4);
    memcpy(pkt + 32, req_mac, 6);
    memcpy(pkt + 38, &req_ip_be, 4);
    (void)write(fd, pkt, sizeof(pkt));
}

static void send_tcp_pkt(int fd, uint32_t cid, uint8_t flags, uint32_t seq, uint32_t ack,
                         const void *payload, size_t plen) {
    uint8_t pkt[1514];
    size_t tcp_len = 20 + plen;
    size_t ip_len  = 20 + tcp_len;
    size_t eth_len = 14 + ip_len;
    if (eth_len > sizeof(pkt)) return;

    uint32_t sip = cid_to_src_ip_be(cid);
    uint16_t sport = cid_to_src_port(cid);

    memcpy(pkt + 0, DST_MAC, 6);
    memcpy(pkt + 6, SRC_MAC, 6);
    pkt[12] = 0x08; pkt[13] = 0x00; /* IPv4 */

    uint8_t *ip = pkt + 14;
    ip[0] = 0x45; ip[1] = 0;
    ip[2] = (uint8_t)(ip_len >> 8); ip[3] = (uint8_t)(ip_len & 0xFF);
    ip[4] = (uint8_t)(cid >> 8);    ip[5] = (uint8_t)(cid & 0xFF);
    ip[6] = 0x40; ip[7] = 0;
    ip[8] = 64;   ip[9] = 6; /* TCP */
    ip[10] = 0;   ip[11] = 0;
    memcpy(ip + 12, &sip, 4);
    memcpy(ip + 16, &DST_IP_BE, 4);
    uint16_t csum = ip_checksum(ip, 20);
    memcpy(ip + 10, &csum, 2);

    uint8_t *tcp = ip + 20;
    uint16_t sp_be = htons(sport), dp_be = htons(DST_PORT);
    uint32_t seq_be = htonl(seq), ack_be = htonl(ack);
    uint16_t win_be = htons(16384);
    memcpy(tcp + 0, &sp_be, 2);
    memcpy(tcp + 2, &dp_be, 2);
    memcpy(tcp + 4, &seq_be, 4);
    memcpy(tcp + 8, &ack_be, 4);
    tcp[12] = 0x50; /* data offset = 5 (20 bytes) */
    tcp[13] = flags;
    memcpy(tcp + 14, &win_be, 2);
    tcp[16] = 0; tcp[17] = 0;
    tcp[18] = 0; tcp[19] = 0;
    if (plen > 0) memcpy(tcp + 20, payload, plen);
    uint16_t tsum = tcp_checksum(sip, DST_IP_BE, tcp, tcp_len);
    memcpy(tcp + 16, &tsum, 2);

    if (eth_len < 60) {
        memset(pkt + eth_len, 0, 60 - eth_len);
        eth_len = 60;
    }
    (void)write(fd, pkt, eth_len);
}

static uint32_t g_syn_ok = 0, g_auth_ok = 0, g_set_ok = 0, g_get_ok = 0, g_rst_rx = 0;

static void drain_bpf(int fd, uint8_t *rbuf, unsigned int rlen, uint32_t max_n) {
    for (;;) {
        ssize_t n = read(fd, rbuf, rlen);
        if (n <= 0) break;
        ssize_t off = 0;
        while (off < n) {
            struct bpf_hdr *bh = (struct bpf_hdr *)(rbuf + off);
            const uint8_t *frm = rbuf + off + bh->bh_hdrlen;
            uint32_t caplen = bh->bh_caplen;
            if (caplen >= 42 && frm[12] == 0x08 && frm[13] == 0x06) {
                /* ARP request for one of our virtual IPs */
                uint16_t oper = (uint16_t)((frm[20] << 8) | frm[21]);
                if (oper == 1) {
                    uint32_t tip;
                    memcpy(&tip, frm + 38, 4);
                    uint8_t b0 = tip & 0xFF, b1 = (tip >> 8) & 0xFF, b2 = (tip >> 16) & 0xFF, b3 = (tip >> 24) & 0xFF;
                    if (b0 == 192 && b1 == 168 && b2 == 50 && b3 >= SRC_IP_BASE && b3 < SRC_IP_BASE + NUM_SRC_IPS) {
                        uint32_t sip;
                        memcpy(&sip, frm + 28, 4);
                        send_arp_reply(fd, tip, frm + 22, sip);
                    }
                }
            } else if (caplen >= 54 && frm[12] == 0x08 && frm[13] == 0x00) {
                const uint8_t *ip = frm + 14;
                if ((ip[0] >> 4) == 4 && ip[9] == 6) {
                    uint32_t ihl = (uint32_t)(ip[0] & 0x0F) * 4;
                    uint32_t ip_tot = (uint32_t)((ip[2] << 8) | ip[3]);
                    uint32_t src_ip, dst_ip;
                    memcpy(&src_ip, ip + 12, 4);
                    memcpy(&dst_ip, ip + 16, 4);
                    if (src_ip == DST_IP_BE && ihl >= 20 && caplen >= 14 + ihl + 20) {
                        const uint8_t *tcp = ip + ihl;
                        uint16_t sp = (uint16_t)((tcp[0] << 8) | tcp[1]);
                        uint16_t dp = (uint16_t)((tcp[2] << 8) | tcp[3]);
                        uint32_t cid;
                        if (sp == DST_PORT && ip_port_to_cid(dst_ip, dp, max_n, &cid)) {
                            uint32_t seq, ack;
                            memcpy(&seq, tcp + 4, 4); seq = ntohl(seq);
                            memcpy(&ack, tcp + 8, 4); ack = ntohl(ack);
                            uint8_t flags = tcp[13];
                            uint32_t thl = (uint32_t)(tcp[12] >> 4) * 4;
                            uint32_t plen = (ip_tot > ihl + thl) ? (ip_tot - ihl - thl) : 0;
                            const uint8_t *pl = tcp + thl;
                            conn_t *c = &conns[cid];

                            if (flags & TCP_RST) {
                                g_rst_rx++;
                            } else if ((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) && c->state == ST_SYN_SENT) {
                                c->rcv_nxt = seq + 1;
                                c->snd_nxt = ack;
                                c->state = ST_AUTH_SENT;
                                c->last_us = (uint32_t)now_us();
                                g_syn_ok++;
                                /* Send ACK + AUTH in one PSH+ACK frame */
                                send_tcp_pkt(fd, cid, TCP_PSH | TCP_ACK, c->snd_nxt, c->rcv_nxt,
                                             AUTH_CMD, sizeof(AUTH_CMD) - 1);
                                c->snd_nxt += (uint32_t)(sizeof(AUTH_CMD) - 1);
                            } else if (plen > 0) {
                                c->rcv_nxt = seq + plen;
                                /* Reply ACK for payload */
                                send_tcp_pkt(fd, cid, TCP_ACK, c->snd_nxt, c->rcv_nxt, NULL, 0);
                                if (c->state == ST_AUTH_SENT && plen >= 5 && memcmp(pl, "+OK\r\n", 5) == 0) {
                                    c->state = ST_AUTH_OK;
                                    g_auth_ok++;
                                } else if (c->state == ST_SET_SENT && plen >= 5 && memcmp(pl, "+OK\r\n", 5) == 0) {
                                    c->state = ST_SET_OK;
                                    g_set_ok++;
                                } else if (c->state == ST_GET_SENT) {
                                    uint32_t kid = cid % g_key_space;
                                    char exp[48];
                                    size_t elen = format_exp_get(exp, sizeof(exp), kid);
                                    if (plen >= elen && memcmp(pl, exp, elen) == 0) {
                                        c->state = ST_GET_OK;
                                        g_get_ok++;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            off += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen);
        }
    }
}

int main(int argc, char **argv) {
    uint32_t target = (argc > 1) ? (uint32_t)strtoul(argv[1], NULL, 10) : 1000000u;
    const char *ifname = (argc > 2) ? argv[2] : "en0";
    uint32_t rate_ps = (argc > 3) ? (uint32_t)strtoul(argv[3], NULL, 10) : 12000u;
    if (argc > 4) {
        uint32_t ks = (uint32_t)strtoul(argv[4], NULL, 10);
        if (ks >= 1) g_key_space = ks;
    }

    if (target == 0 || target > MAX_CONNS) {
        fprintf(stderr, "target must be 1..%d\n", MAX_CONNS);
        return 1;
    }
    if (rate_ps < 100) rate_ps = 100;

    signal(SIGINT, on_sigint);

    conns = calloc(target, sizeof(conn_t));
    if (!conns) {
        perror("calloc");
        return 1;
    }

    unsigned int blen = 0;
    int fd = open_bpf(ifname, &blen);
    if (fd < 0) return 1;
    uint8_t *rbuf = malloc(blen);
    if (!rbuf) { perror("malloc"); return 1; }

    printf("=== Raw-Ethernet BPF Client: target=%u on %s (rate=%u/s, keys=%u, RAM=%.1f MiB) ===\n",
           target, ifname, rate_ps, g_key_space, (double)target * sizeof(conn_t) / (1024.0 * 1024.0));
    fflush(stdout);

    uint64_t interval_us = 1000000ULL / rate_ps;
    if (interval_us < 1) interval_us = 1;

    /* Phase 1: OPEN + AUTH */
    uint64_t t0 = now_us();
    uint64_t next_tx = t0;
    uint64_t last_rep = t0;
    uint32_t launched = 0;
    while (!g_stop && (launched < target || (g_auth_ok + g_rst_rx) < target)) {
        drain_bpf(fd, rbuf, blen, target);
        uint64_t now = now_us();
        while (launched < target && now >= next_tx) {
            uint32_t isn = 0x10000000u + launched * 64u;
            conns[launched].snd_nxt = isn + 1;
            conns[launched].rcv_nxt = 0;
            conns[launched].state = ST_SYN_SENT;
            conns[launched].last_us = (uint32_t)now;
            send_tcp_pkt(fd, launched, TCP_SYN, isn, 0, NULL, 0);
            launched++;
            next_tx += interval_us;
            if ((launched & 63u) == 0) {
                drain_bpf(fd, rbuf, blen, target);
                now = now_us();
            }
        }
        if (now - last_rep >= 2000000ULL) {
            last_rep = now;
            printf("  [OPEN+AUTH] sent=%u syn_ok=%u auth_ok=%u rst=%u (%.1fs)\n",
                   launched, g_syn_ok, g_auth_ok, g_rst_rx, (now - t0) / 1e6);
            fflush(stdout);
        }
        if (launched >= target && now - t0 > (uint64_t)target * interval_us + 8000000ULL) {
            break;
        }
        usleep(50);
    }
    double open_s = (now_us() - t0) / 1e6;
    printf("[OPEN+AUTH DONE] syn_ok=%u/%u auth_ok=%u/%u rst=%u in %.2fs (%.0f conn/s)\n",
           g_syn_ok, target, g_auth_ok, target, g_rst_rx, open_s, g_auth_ok / (open_s > 0 ? open_s : 1));
    fflush(stdout);

    /* Phase 2: SET on all authenticated sockets */
    t0 = now_us(); next_tx = t0; last_rep = t0;
    uint32_t set_sent = 0;
    for (uint32_t i = 0; i < target && !g_stop; i++) {
        drain_bpf(fd, rbuf, blen, target);
        if (conns[i].state != ST_AUTH_OK) continue;
        while (now_us() < next_tx && !g_stop) drain_bpf(fd, rbuf, blen, target);
        conns[i].state = ST_SET_SENT;
        uint32_t kid = i % g_key_space;
        char cmd[80];
        size_t clen = format_set_cmd(cmd, sizeof(cmd), kid);
        send_tcp_pkt(fd, i, TCP_PSH | TCP_ACK, conns[i].snd_nxt, conns[i].rcv_nxt,
                     cmd, clen);
        conns[i].snd_nxt += (uint32_t)clen;
        set_sent++;
        next_tx += interval_us;
        if ((i & 16383u) == 0 && now_us() - last_rep >= 2000000ULL) {
            last_rep = now_us();
            printf("  [SET] sent=%u ok=%u\n", set_sent, g_set_ok);
            fflush(stdout);
        }
    }
    uint64_t drain_end = now_us() + 3000000ULL;
    while (!g_stop && g_set_ok < set_sent && now_us() < drain_end) {
        drain_bpf(fd, rbuf, blen, target);
        usleep(100);
    }
    double set_s = (now_us() - t0) / 1e6;
    printf("[SET DONE] ok=%u/%u in %.2fs (%.0f ops/s)\n",
           g_set_ok, set_sent, set_s, g_set_ok / (set_s > 0 ? set_s : 1));
    fflush(stdout);

    /* Phase 3: Verified GET on all SET_OK sockets */
    t0 = now_us(); next_tx = t0; last_rep = t0;
    uint32_t get_sent = 0;
    for (uint32_t i = 0; i < target && !g_stop; i++) {
        drain_bpf(fd, rbuf, blen, target);
        if (conns[i].state != ST_SET_OK) continue;
        while (now_us() < next_tx && !g_stop) drain_bpf(fd, rbuf, blen, target);
        conns[i].state = ST_GET_SENT;
        uint32_t kid = i % g_key_space;
        char cmd[64];
        size_t clen = format_get_cmd(cmd, sizeof(cmd), kid);
        send_tcp_pkt(fd, i, TCP_PSH | TCP_ACK, conns[i].snd_nxt, conns[i].rcv_nxt,
                     cmd, clen);
        conns[i].snd_nxt += (uint32_t)clen;
        get_sent++;
        next_tx += interval_us;
        if ((i & 16383u) == 0 && now_us() - last_rep >= 2000000ULL) {
            last_rep = now_us();
            printf("  [GET] sent=%u ok=%u\n", get_sent, g_get_ok);
            fflush(stdout);
        }
    }
    drain_end = now_us() + 3000000ULL;
    while (!g_stop && g_get_ok < get_sent && now_us() < drain_end) {
        drain_bpf(fd, rbuf, blen, target);
        usleep(100);
    }
    double get_s = (now_us() - t0) / 1e6;
    printf("[GET DONE] ok=%u/%u in %.2fs (%.0f ops/s)\n",
           g_get_ok, get_sent, get_s, g_get_ok / (get_s > 0 ? get_s : 1));
    fflush(stdout);

    /* Phase 4: Paced TCP RST close so Dell HUD drops cleanly back to 0 */
    printf("[CLOSE] Sending paced RSTs...\n");
    fflush(stdout);
    uint64_t rst_int_us = 1000000ULL / 15000ULL;
    next_tx = now_us();
    uint32_t closed = 0;
    for (uint32_t i = 0; i < target; i++) {
        if (conns[i].state >= ST_SYN_SENT) {
            while (now_us() < next_tx) {}
            send_tcp_pkt(fd, i, TCP_RST | TCP_ACK, conns[i].snd_nxt, conns[i].rcv_nxt, NULL, 0);
            next_tx += rst_int_us;
            closed++;
        }
    }
    printf("[CLOSE DONE] %u RSTs sent.\n", closed);

    free(rbuf);
    free(conns);
    close(fd);
    return 0;
}
