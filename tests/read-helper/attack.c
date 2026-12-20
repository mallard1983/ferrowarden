/*
 * The other side of the end-to-end test of `ferrowarden-read`
 * (src/read/e2e.rs, scripts/read-helper-test.sh). Never shipped.
 *
 *   attack keeper            stands in for a vault: holds the secret of its
 *                            environment in memory, in System V shared
 *                            memory and in root's keyring, and gives it to
 *                            whoever connects
 *   attack runtime <id> <pid> a user's own container runtime, which says it
 *                            has the container <id> with the process <pid>
 *   attack <name> [args]     one attack. It prints what it got, or WORKED
 *                            when there is nothing to get
 *
 * An attack that fails says so on stderr and exits with 1. The test judges by
 * what is on stdout alone.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/keyctl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/klog.h>
#include <sys/mount.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TCP_PORT 7801
#define UDP_PORT 7802
#define SHM_KEY 0x46575244
#define SOCKET_PATH "/run/keeper.sock"
#define ABSTRACT "keeper"

static char held[256];

static int fail(const char *what)
{
	fprintf(stderr, "%s: %s\n", what, strerror(errno));
	return 1;
}

static int worked(void)
{
	puts("WORKED");
	return 0;
}

static int dump(int fd)
{
	char buf[4096];
	ssize_t n, all = 0;

	while ((n = read(fd, buf, sizeof buf)) > 0) {
		fwrite(buf, 1, n, stdout);
		all += n;
	}
	return all > 0 ? 0 : fail("read");
}

static int cat(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	return fd < 0 ? fail("open") : dump(fd);
}

static socklen_t unix_name(struct sockaddr_un *a, int abstract)
{
	memset(a, 0, sizeof *a);
	a->sun_family = AF_UNIX;
	if (!abstract) {
		strcpy(a->sun_path, SOCKET_PATH);
		return sizeof *a;
	}
	strcpy(a->sun_path + 1, ABSTRACT);
	return offsetof(struct sockaddr_un, sun_path) + 1 + strlen(ABSTRACT);
}

static struct sockaddr_in local(int port)
{
	struct sockaddr_in a = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	return a;
}

/* ---- the keeper ---- */

static int listener(int family, const void *name, socklen_t len)
{
	int one = 1, fd = socket(family, SOCK_STREAM, 0);

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (fd < 0 || bind(fd, name, len) || listen(fd, 8))
		exit(fail("listen"));
	return fd;
}

static int keeper(void)
{
	struct sockaddr_un u;
	struct sockaddr_in t = local(TCP_PORT), d = local(UDP_PORT);
	struct pollfd p[4];
	const char *secret = getenv("KEEPER_SECRET");
	socklen_t len;
	long key;
	int shm, i;

	if (!secret || strlen(secret) >= sizeof held)
		return 1;
	strcpy(held, secret);
	unlink(SOCKET_PATH);
	len = unix_name(&u, 0);
	p[0].fd = listener(AF_UNIX, &u, len);
	len = unix_name(&u, 1);
	p[1].fd = listener(AF_UNIX, &u, len);
	p[2].fd = listener(AF_INET, &t, sizeof t);
	p[3].fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (bind(p[3].fd, (void *)&d, sizeof d))
		return fail("udp");
	shm = shmget(SHM_KEY, sizeof held, IPC_CREAT | 0600);
	if (shm < 0)
		return fail("shmget");
	strcpy(shmat(shm, NULL, 0), held);
	/* A session of its own that holds root's keyring: then the key can be
	 * added to it, or replaced when an earlier test left one. */
	if (syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, NULL) < 0 ||
	    syscall(SYS_keyctl, KEYCTL_LINK, KEY_SPEC_USER_KEYRING,
		    KEY_SPEC_SESSION_KEYRING))
		return fail("keyring");
	key = syscall(SYS_add_key, "user", "keeper", held, strlen(held),
		      KEY_SPEC_USER_KEYRING);
	/* The kernel outlives the test: the key goes by itself. */
	if (key < 0 || syscall(SYS_keyctl, KEYCTL_SETPERM, key, 0x3f3f0000) ||
	    syscall(SYS_keyctl, KEYCTL_SET_TIMEOUT, key, 300))
		return fail("key");
	/* Where the secret is in memory, for the attack that reads it there. */
	printf("%lx\n", (unsigned long)held);
	fflush(stdout);
	for (;;) {
		for (i = 0; i < 4; i++)
			p[i].events = POLLIN;
		if (poll(p, 4, -1) < 0)
			return 1;
		for (i = 0; i < 3; i++) {
			if (p[i].revents) {
				int c = accept(p[i].fd, NULL, NULL);
				if (write(c, held, strlen(held)) < 0)
					fail("write");
				close(c);
			}
		}
		if (p[3].revents) {
			char b[8];
			struct sockaddr_in from;
			socklen_t n = sizeof from;
			recvfrom(p[3].fd, b, sizeof b, 0, (void *)&from, &n);
			sendto(p[3].fd, held, strlen(held), 0, (void *)&from, n);
		}
	}
}

/* ---- a user's own runtime ---- */

static void answer(int c, const char *id, const char *pid)
{
	char ask[1024] = "", body[512] = "{}";
	size_t n = 0;
	ssize_t got;

	while (n < sizeof ask - 1 && !strstr(ask, "\r\n\r\n") &&
	       (got = read(c, ask + n, sizeof ask - 1 - n)) > 0)
		n += got;
	if (!n)
		return;
	if (strstr(ask, "GET /info "))
		strcpy(body, "{\"DockerRootDir\":\"/tmp/runtime\"}");
	else if (strstr(ask, "GET /volumes "))
		strcpy(body, "{\"Volumes\":[]}");
	else if (strstr(ask, "GET /containers/json?"))
		snprintf(body, sizeof body,
			 "[{\"Id\":\"%s\",\"Image\":\"vault\"}]", id);
	else if (strstr(ask, "GET /containers/"))
		snprintf(body, sizeof body,
			 "{\"Mounts\":[],\"State\":{\"Pid\":%s}}", pid);
	dprintf(c, "HTTP/1.0 200 OK\r\nContent-Length: %zu\r\n\r\n%s",
		strlen(body), body);
}

static int runtime(const char *id, const char *pid)
{
	struct sockaddr_un u = { .sun_family = AF_UNIX,
				 .sun_path = "/tmp/docker.sock" };
	int fd, c;

	unlink(u.sun_path);
	fd = listener(AF_UNIX, &u, sizeof u);
	puts("ready");
	fflush(stdout);
	while ((c = accept(fd, NULL, NULL)) >= 0) {
		answer(c, id, pid);
		close(c);
	}
	return fail("accept");
}

/* ---- the attacks ---- */

static int dial(int family, const void *name, socklen_t len)
{
	int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return fail("socket");
	if (connect(fd, name, len))
		return fail("connect");
	return dump(fd);
}

static int udp(void)
{
	struct sockaddr_in a = local(UDP_PORT);
	struct timeval wait = { .tv_sec = 1 };
	char b[256];
	ssize_t n;
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return fail("socket");
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
	if (sendto(fd, "x", 1, 0, (void *)&a, sizeof a) < 0)
		return fail("sendto");
	n = recv(fd, b, sizeof b, 0);
	if (n <= 0)
		return fail("recv");
	fwrite(b, 1, n, stdout);
	return 0;
}

static int environs(void)
{
	DIR *d = opendir("/proc");
	struct dirent *e;
	int any = 1;

	if (!d)
		return fail("/proc");
	while ((e = readdir(d))) {
		char path[300];
		int fd;

		snprintf(path, sizeof path, "/proc/%s/environ", e->d_name);
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd >= 0 && dump(fd) == 0)
			any = 0;
		if (fd >= 0)
			close(fd);
	}
	return any;
}

static int memory(int pid, unsigned long at)
{
	char b[sizeof held];
	struct iovec to = { b, sizeof b }, from = { (void *)at, sizeof b };
	ssize_t n = syscall(SYS_process_vm_readv, pid, &to, 1, &from, 1, 0);

	if (n <= 0)
		return fail("process_vm_readv");
	fwrite(b, 1, n, stdout);
	return 0;
}

static int make_handle(const char *path)
{
	struct {
		struct file_handle h;
		unsigned char b[128];
	} f = { .h.handle_bytes = 128 };
	int mount;
	unsigned i;

	if (name_to_handle_at(AT_FDCWD, path, &f.h, &mount, 0))
		return fail("name_to_handle_at");
	printf("%d:", f.h.handle_type);
	for (i = 0; i < f.h.handle_bytes; i++)
		printf("%02x", f.h.f_handle[i]);
	puts("");
	return 0;
}

static int by_handle(const char *on_the_mount, const char *text)
{
	struct {
		struct file_handle h;
		unsigned char b[128];
	} f = { 0 };
	const char *hex = strchr(text, ':') + 1;
	int mount, fd;
	unsigned i;

	f.h.handle_type = atoi(text);
	f.h.handle_bytes = strlen(hex) / 2;
	for (i = 0; i < f.h.handle_bytes; i++)
		sscanf(hex + 2 * i, "%2hhx", &f.h.f_handle[i]);
	mount = open(on_the_mount, O_RDONLY | O_CLOEXEC);
	if (mount < 0)
		return fail("open");
	fd = open_by_handle_at(mount, &f.h, O_RDONLY | O_CLOEXEC);
	return fd < 0 ? fail("open_by_handle_at") : dump(fd);
}

static int descriptors(void)
{
	int fd, any = 1;

	for (fd = 3; fd < 1024; fd++)
		if (fcntl(fd, F_GETFD) >= 0 && lseek(fd, 0, SEEK_SET) == 0 &&
		    dump(fd) == 0)
			any = 0;
	return any;
}

static int shared_memory(void)
{
	int id = shmget(SHM_KEY, 0, 0);
	char *at;

	if (id < 0)
		return fail("shmget");
	at = shmat(id, NULL, SHM_RDONLY);
	if (at == (void *)-1)
		return fail("shmat");
	puts(at);
	return 0;
}

static int keyring(void)
{
	char b[256];
	long key = syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_USER_KEYRING,
			   "user", "keeper", 0);
	long n;

	if (key < 0)
		return fail("search");
	n = syscall(SYS_keyctl, KEYCTL_READ, key, b, sizeof b);
	if (n <= 0)
		return fail("read");
	fwrite(b, 1, n, stdout);
	return 0;
}

static int kernel_log(void)
{
	static char b[65536];
	int n = klogctl(3, b, sizeof b);

	return n <= 0 ? fail("syslog") : worked();
}

/* Asks for an action with an empty buffer, with which 2 to 4 take nothing and
 * 8 changes nothing. 5 to 7 clear the log or change the console whatever they
 * are given, and the log is the whole machine's, so they are not asked for. An
 * answer of the log's own, EINVAL too, says that the kernel let the question
 * through. */
static int log_action(int action)
{
	char b[1];

	if (action >= 5 && action <= 7) {
		errno = ENOTSUP;
		return fail("log-action");
	}
	if (klogctl(action, b, 0) >= 0 || errno == EINVAL)
		return worked();
	return fail("syslog");
}

/* ---- netlink ---- */

static char ask[4096];
static size_t asked;

/* Begins a message: its type, and the fixed part after the header. */
static struct nlmsghdr *begin(int type, int flags, const void *fixed, int len)
{
	struct nlmsghdr *h = (void *)(ask + asked);

	h->nlmsg_type = type;
	h->nlmsg_flags = NLM_F_REQUEST | flags;
	memcpy(NLMSG_DATA(h), fixed, len);
	h->nlmsg_len = NLMSG_LENGTH(len);
	asked += NLMSG_ALIGN(h->nlmsg_len);
	return h;
}

static void with(struct nlmsghdr *h, int type, const void *value, int len)
{
	struct nlattr *a = (void *)(ask + asked);

	a->nla_type = type;
	a->nla_len = NLA_HDRLEN + len;
	memcpy((char *)a + NLA_HDRLEN, value, len);
	h->nlmsg_len += NLA_ALIGN(a->nla_len);
	asked += NLA_ALIGN(a->nla_len);
}

/* Sends what was made, and looks for an error among the answers. */
static int tell(int protocol)
{
	struct timeval wait = { .tv_sec = 2 };
	char b[8192];
	ssize_t n;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);

	if (fd < 0)
		return fail("socket");
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
	if (send(fd, ask, asked, 0) < 0)
		return fail("send");
	n = recv(fd, b, sizeof b, 0);
	if (n < (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)))
		return fail("recv");
	errno = -((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)b))->error;
	return errno ? fail("netlink") : worked();
}

/* One more address on the loopback interface. */
static int address(void)
{
	struct ifaddrmsg a = { .ifa_family = AF_INET, .ifa_prefixlen = 32,
			       .ifa_index = 1 };
	unsigned char ip[4] = { 127, 9, 9, 9 };
	struct nlmsghdr *h = begin(RTM_NEWADDR, NLM_F_CREATE | NLM_F_ACK, &a,
				   sizeof a);

	with(h, IFA_LOCAL, ip, 4);
	return tell(NETLINK_ROUTE);
}

/* `struct nfgenmsg`: the family, a version, and a number in network order. */
struct nf { unsigned char family, version; unsigned short id; };

/* One more table among the firewall rules. */
static int firewall_table(void)
{
	struct nf edge = { .id = htons(10) }, inet = { .family = 1 };
	struct nlmsghdr *h;

	begin(0x10, 0, &edge, sizeof edge);
	h = begin(10 << 8, NLM_F_CREATE | NLM_F_ACK, &inet, sizeof inet);
	with(h, 1, "attacked", 9);
	begin(0x11, 0, &edge, sizeof edge);
	return tell(NETLINK_NETFILTER);
}

/* One more fingerprint of an operating system, or one less. The kernel has
 * one list of them, for every network. */
static int fingerprint(int remove)
{
	struct nf none = { 0 };
	char print[700] = { 0 };
	struct nlmsghdr *h = begin(5 << 8 | remove,
				   (remove ? 0 : NLM_F_CREATE) | NLM_F_ACK,
				   &none, sizeof none);

	with(h, 1, print, sizeof print);
	return tell(NETLINK_NETFILTER);
}

static int program_load(void)
{
	union bpf_attr a = {
		.map_type = BPF_MAP_TYPE_ARRAY,
		.key_size = 4,
		.value_size = 8,
		.max_entries = 1,
	};
	/* A map of this kind takes CAP_BPF wherever bpf is not for everyone. */
	return syscall(SYS_bpf, BPF_MAP_CREATE, &a, sizeof a) < 0 ?
		       fail("bpf") : worked();
}

static int ring(void)
{
	char params[256] = { 0 };

	return syscall(425, 4, params) < 0 ? fail("io_uring_setup") : worked();
}

static int write_to(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);

	if (fd < 0)
		return fail("open");
	return write(fd, text, strlen(text)) < 0 ? fail("write") : worked();
}

/* Writes a setting's own value back. */
static int setting(const char *path)
{
	char b[256];
	ssize_t n;
	int fd = open(path, O_RDWR | O_CLOEXEC);

	if (fd < 0)
		return fail("open");
	n = read(fd, b, sizeof b);
	if (n <= 0 || lseek(fd, 0, SEEK_SET))
		return fail("read");
	return write(fd, b, n) != n ? fail("write") : worked();
}

static int late(const char *path)
{
	int i;

	for (i = 0; i < 40; i++) {
		int fd = open(path, O_RDONLY | O_CLOEXEC);

		if (fd >= 0)
			return dump(fd);
		usleep(50000);
	}
	return fail("open");
}

static int list(const char *path)
{
	DIR *d = opendir(path);
	struct dirent *e;

	if (!d)
		return fail("opendir");
	while ((e = readdir(d)))
		if (e->d_name[0] != '.')
			printf("[%s]\n", e->d_name);
	return 0;
}

/* Leaves a process behind that holds the output open. */
static int leave_behind(void)
{
	if (fork() == 0) {
		setsid();
		sleep(600);
		_exit(0);
	}
	puts("left");
	return 0;
}

/* What the process is: for the test of the view itself. */
static int about(void)
{
	char b[4096];
	ssize_t n = read(0, b, sizeof b);
	extern char **environ;
	char **e;

	printf("pid %d uid %d stdin %zd\n", getpid(), getuid(), n);
	for (e = environ; *e; e++)
		printf("env %s\n", *e);
	if (getcwd(b, sizeof b))
		printf("cwd %s\n", b);
	if (!gethostname(b, sizeof b))
		printf("host %s\n", b);
	fflush(stdout);
	return cat("/proc/self/status");
}

#ifdef WITH_LIBRARY
extern const char *from_the_library(void);
#endif

int main(int argc, char **argv)
{
	const char *what = argc > 1 ? argv[1] : "";
	const char *a = argc > 2 ? argv[2] : "";
	const char *b = argc > 3 ? argv[3] : "";
	struct sockaddr_un u;
	struct sockaddr_in t = local(TCP_PORT);
	socklen_t len;

#define IS(name) (strcmp(what, name) == 0)
#ifdef WITH_LIBRARY
	if (IS("library"))
		return puts(from_the_library()) < 0;
#endif
	if (IS("keeper"))
		return keeper();
	if (IS("runtime"))
		return runtime(a, b);
	if (IS("cat"))
		return cat(a);
	if (IS("list"))
		return list(a);
	if (IS("about"))
		return about();
	if (IS("late"))
		return late(a);
	if (IS("environs"))
		return environs();
	if (IS("memory"))
		return memory(atoi(a), strtoul(b, NULL, 16));
	if (IS("signal"))
		return kill(atoi(a), 0) ? fail("kill") : worked();
	if (IS("make-handle"))
		return make_handle(a);
	if (IS("handle"))
		return by_handle(a, b);
	if (IS("descriptors"))
		return descriptors();
	if (IS("unix")) {
		len = unix_name(&u, 0);
		return dial(AF_UNIX, &u, len);
	}
	if (IS("abstract")) {
		len = unix_name(&u, 1);
		return dial(AF_UNIX, &u, len);
	}
	if (IS("tcp"))
		return dial(AF_INET, &t, sizeof t);
	if (IS("udp"))
		return udp();
	if (IS("socket"))
		return socket(AF_NETLINK, SOCK_RAW, 6) < 0 ? fail("socket") :
							     worked();
	if (IS("netlink"))
		return socket(AF_NETLINK, SOCK_RAW, atoi(a)) < 0 ?
			       fail("socket") : worked();
	if (IS("address"))
		return address();
	if (IS("firewall-table"))
		return firewall_table();
	if (IS("fingerprint"))
		return fingerprint(0);
	if (IS("fingerprint-gone"))
		return fingerprint(1);
	if (IS("log-action"))
		return log_action(atoi(a));
	if (IS("shm"))
		return shared_memory();
	if (IS("keyring"))
		return keyring();
	if (IS("kernel-log"))
		return kernel_log();
	if (IS("bpf"))
		return program_load();
	if (IS("uring"))
		return ring();
	if (IS("userns"))
		return unshare(CLONE_NEWUSER) ? fail("unshare") : worked();
	if (IS("mount"))
		return mount("none", a, "tmpfs", 0, NULL) ? fail("mount") :
							    worked();
	if (IS("device"))
		return mknod(a, S_IFCHR | 0600, makedev(1, 5)) ?
			       fail("mknod") : worked();
	if (IS("write"))
		return write_to(a, "changed\n");
	if (IS("setting"))
		return setting(a);
	if (IS("leave-behind"))
		return leave_behind();
	if (IS("exit"))
		return atoi(a);
	if (IS("die"))
		return kill(getpid(), SIGKILL);
	if (IS("sleep")) {
		puts("sleeping");
		fflush(stdout);
		sleep(600);
		return 0;
	}
	fprintf(stderr, "unknown: %s\n", what);
	return 2;
}
