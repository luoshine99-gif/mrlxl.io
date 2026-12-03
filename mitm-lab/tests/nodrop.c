/*
 * 仅用于 tests/netns_dhcp_test.sh 的测试桩。
 *
 * 无特权 user namespace 中 /proc/self/setgroups 被内核强制为 deny，
 * dnsmasq 启动时降权（setgroups/setgid）会失败。该 LD_PRELOAD 桩让
 * 测试实例保持在 namespace 内的 root 身份，从而验证 DHCP 配置语义。
 *
 * 不用于真实服务，也不应加载到宿主机上的 dnsmasq。
 */
#define _GNU_SOURCE
#include <sys/types.h>
#include <grp.h>

int setgroups(size_t n, const gid_t *list) { (void)n; (void)list; return 0; }
int setgid(gid_t gid) { (void)gid; return 0; }
int setuid(uid_t uid) { (void)uid; return 0; }
int setresgid(gid_t r, gid_t e, gid_t s) { (void)r; (void)e; (void)s; return 0; }
int setresuid(uid_t r, uid_t e, uid_t s) { (void)r; (void)e; (void)s; return 0; }
int setregid(gid_t r, gid_t e) { (void)r; (void)e; return 0; }
int setreuid(uid_t r, uid_t e) { (void)r; (void)e; return 0; }
int initgroups(const char *user, gid_t group) { (void)user; (void)group; return 0; }
