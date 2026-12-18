#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <utime.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
	#define WIN32_LEAN_AND_MEAN
	#include <winsock2.h>
	#include <windows.h>
	#include <wincrypt.h>
	#include <fileapi.h>
	#include <sys/utime.h>

	#define socklen_t		int
	#define lstat			stat
	#define MSG_NOSIGNAL		0
	#define NO_INOTIFY

	#define WITH_SELECT

	#define INOTIFY_FLAGS		0
	#define INOTIFY_FILE_FLAGS	0

	static int lutimes(const char *sync_file, struct timeval times[2]) {
		struct _utimbuf time_buf;
		time_buf.actime = times[0].tv_sec;
		time_buf.modtime = times[1].tv_sec;
		return _utime(sync_file, &time_buf);
	}

	#undef MAX_PATH

	#define open(path, oflag, pmode) _open(path, (oflag) | O_BINARY, (pmode) | _S_IREAD | _S_IWRITE)

	#define IS_LNK(m)		0
	#define IS_SYNC_FILE(m)		(((m) & S_IFMT) == S_IFREG)
#else
	#include <netdb.h>
	#include <netinet/in.h>
	#include <arpa/inet.h>
	#include <sys/inotify.h>
	#include <sys/socket.h>
	#include <sys/time.h>
	#include <sys/file.h>

	#define WITH_POLL

	#define INOTIFY_FLAGS		IN_CREATE | IN_DELETE | IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO | IN_MOVED_FROM | IN_DONT_FOLLOW | IN_EXCL_UNLINK
	#define INOTIFY_FILE_FLAGS	IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_TO | IN_MOVED_FROM | IN_DONT_FOLLOW | IN_EXCL_UNLINK

	#define IS_LNK(m)		(((m) & S_IFMT) == S_IFLNK)
	#define IS_SYNC_FILE(m)		((((m) & S_IFMT) == S_IFREG) || (((m) & S_IFMT) == S_IFLNK))
#endif

#include "khash.h"
#include "doops.h"
#include "monocypher.c"


#define EVENT_SIZE		(sizeof (struct inotify_event))
#define EVENT_BUF_LEN		(1024 * (EVENT_SIZE + 16 ))
#define INOTIFY_CACHE		1024

#define MAX_MESSAGE		0x48000000
#ifndef O_NOFOLLOW
	#define O_NOFOLLOW		0
#endif
#ifndef O_NONBLOCK
	#define O_NONBLOCK		0
#endif
// Until a connection has delivered one correctly signed message, its peer is unauthenticated (only the source IP
// was checked): such a connection may not even announce a message larger than this.
#define PREAUTH_MAX_MESSAGE	0x100000
// A connection that has delivered a valid message within this many seconds is considered alive: a new
// connection from the same address cannot replace it (peers exchange PING every ~5s, so silence this long = dead).
#ifndef REPLACE_IDLE
	#define REPLACE_IDLE		30
#endif
// Most data we queue for one connection that is not draining it (one maximum message plus slack for control
// traffic). A peer that falls this far behind is disconnected; its next connection starts with a full resync.
#ifndef WRITE_BUFFER_MAX
	#define WRITE_BUFFER_MAX	(MAX_MESSAGE + 0x4000000)
#endif
// ignore_io is cleaned of stale inodes once it holds at least this many entries (and again whenever it doubles)
#ifndef IGNORE_IO_PRUNE_MIN
	#define IGNORE_IO_PRUNE_MIN	65536
#endif
// receive buffers start small and grow as bytes really arrive, never by what the length prefix claims
#define RX_INITIAL_CAP		0x10000
// a message that stops making progress for this long (seconds) gets its connection dropped
#define RX_STALL_TIMEOUT	30
#ifndef MSG_DONTWAIT
	#define MSG_DONTWAIT		0
#endif
#define MAX_FILESIZE	(MAX_MESSAGE - 0x400)
#define MAX_PATH		4096

#define DEBUG_PRINT(f, ...)	fprintf(stderr, "%s [%i] ",timestamp(), __LINE__), fprintf(stderr, (f), ##__VA_ARGS__)				
#define DEBUG_INFO(...)		fprintf(stderr, __VA_ARGS__)

KHASH_MAP_INIT_INT(fd_to_name, char *)
KHASH_MAP_INIT_INT64(inotify_ignore, uint64_t)
#define OWN_CHANGE_QUEUE 4
struct own_change {
	time_t when;		// of the latest change
	int count;		// changes of this kind on this path whose event has not been seen yet
	int origins[OWN_CHANGE_QUEUE];	// who asked for each, oldest first (index in hosts[], -1 = unknown / beyond the queue)
};
KHASH_MAP_INIT_STR(own_changes, struct own_change)
// reverse index: directory path -> watch descriptor (keys are owned strdup'ed strings)
KHASH_MAP_INIT_STR(path_to_wd, int)

static char * timestamp() {
	time_t now = time(NULL); 
	char * time = asctime(gmtime(&now));
	time[strlen(time)-1] = '\0'; // Remove \n
	return time;
}

// Per-connection cryptographic session (see "authenticated sessions" below).
struct session {
	int active;				// our HELLO was generated (ephemeral key below is valid)
	int established;		// the peer's HELLO was verified and the keys derived
	int role;				// 0 = we opened the TCP connection (initiator), 1 = we accepted it (responder)
	unsigned char eph_priv[32];		// wiped as soon as the keys are derived
	unsigned char eph_pub[32];
	unsigned char nonce[32];
	unsigned char id[32];			// session id: binds every message to this very connection
	unsigned char send_key[32];
	unsigned char recv_key[32];
	uint64_t send_ctr;
	uint64_t recv_ctr;
};

// incremental (non-blocking) receive state of one connection
struct rx_state {
	unsigned char hdr[4];		// 4-byte length prefix, as far as received
	unsigned int hdr_len;
	unsigned char *buf;		// message body, grown as data arrives
	unsigned int cap;
	unsigned int size;		// announced body size
	unsigned int got;
	int authed;			// this connection has delivered a validly signed message
	time_t last_rx;			// last time bytes arrived (stall detection)
};

struct remote_client {
	int sock;
	int sock_accept;
	char hostname[0x100];
	int port;
	unsigned char public_key[32];
	struct sockaddr_in servaddr;
	time_t timestamp;

	unsigned char *write_buffer;
	int write_buffer_len;

	unsigned char *write_buffer_a;
	int write_buffer_len_a;

	time_t connect_request;

	int have_key;
	int have_key_a;

	struct rx_state rx;		// state for sock
	struct rx_state rx_a;		// state for sock_accept

	unsigned char peer_key[32];	// --peer-keys: the public key this host must sign with
	int has_peer_key;

	struct session ses;		// crypto session of sock
	struct session ses_a;		// crypto session of sock_accept
};

static struct remote_client *hosts = NULL;
static int clients = 0;
static char *root_path = NULL;
static int root_path_len = 0;

// Deepest directory level that is synced / watched / walked (counted from the sync root). Real trees are far
// shallower. Without a bound, ONE message from a peer ("a/a/a/.../a/f", ~2000 levels fit in a path) makes the daemon
// rescan the whole subtree for every directory it creates (quadratic work: minutes of 100% CPU) and recurse deep
// enough to overflow the stack in the tree walkers. Peers' paths beyond it are refused (makeSafePath); local
// directories beyond it are ignored.
#ifndef MAX_SYNC_DEPTH
	#define MAX_SYNC_DEPTH	128
#endif

// number of path components below the sync root (the root itself = 0)
static int pathDepth(const char *abs_path) {
	size_t len = strlen(abs_path);
	if (len <= (size_t)root_path_len)
		return 0;
	int depth = 0;
	for (const char *p = abs_path + root_path_len; *p; p ++)
		if ((*p == '/') || (*p == '\\'))
			depth ++;
	return depth;
}
static int enable_file_delete = 0;

// What a node does with a change it has just applied for a peer (see the own-change table below):
// by default it passes the change on to all its OTHER peers - that is how a change travels through a node to peers
// the origin is not connected to (chain, star, partial mesh). --no-relay turns that off completely: only for a full
// mesh, where every peer hears from the origin directly and the forwarded copy is pure noise.
static int no_relay = 0;
static khash_t(inotify_ignore) *ignore_io = NULL;
static khash_t(path_to_wd) *path_map = NULL;

// The skip table remembers, per inode, the ctime that a file had right after WE changed it (wrote it, set its
// times, chmod-ed it). An IN_ATTRIB event is ours (-> skip) only if the ctime is still exactly that one.
// ctime and not mtime: a chmod / chown does not touch the mtime, so an mtime comparison cannot tell a later
// external chmod from our own change. 64-bit nanoseconds (the old table kept an unsigned 32-bit mtime).
static uint64_t ctimeNs(const struct stat *st) {
#if defined(_WIN32)
	return (uint64_t)st->st_ctime * 1000000000ULL;
#elif defined(__APPLE__)
	return (uint64_t)st->st_ctimespec.tv_sec * 1000000000ULL + (uint64_t)st->st_ctimespec.tv_nsec;
#else
	return (uint64_t)st->st_ctim.tv_sec * 1000000000ULL + (uint64_t)st->st_ctim.tv_nsec;
#endif
}

void add_skip_event(const char *full_path) {
	struct stat buf;
	if (lstat(full_path, &buf))
		return;

	int absent;
	khint_t k = kh_put(inotify_ignore, ignore_io, buf.st_ino, &absent);
	kh_value(ignore_io, k) = ctimeNs(&buf);
}

// 1 = nothing to do (the file is gone, or this is the echo of our own change), 0 = a change from outside.
// A file we have no record of has not been changed by us: its events are processed.
int skip_event(const char *full_path) {
	struct stat buf;
	if (lstat(full_path, &buf))
		return 1;

	khint_t k = kh_get(inotify_ignore, ignore_io, buf.st_ino);
	if ((k != kh_end(ignore_io)) && (kh_exist(ignore_io, k)) && (kh_value(ignore_io, k) == ctimeNs(&buf)))
		return 1;
	return 0;
}

// Changes WE make because a peer told us to. The kernel reports them back as ordinary events and, without this table,
// they would be announced to the network like local changes. What happens to them instead:
//   default      announced to every peer EXCEPT the one that sent the change (so a change still travels through
//                this node to peers the origin is not connected to, but is not bounced back to where it came from)
//   --no-relay   not announced at all
// kinds:  'M' file moved into place   'D' delete   'C' directory created   'A' attributes (mode / mtime)
//         'R' an existing entry removed to make room for a replacement (its event is just an artifact)
// The table is keyed by kind + path (a deleted file leaves no inode to recognise it by) and each entry is consumed
// by the single event it was made for, so a LOCAL change of the same path a moment later is still announced.
// Entries older than OWN_CHANGE_TTL seconds are ignored and dropped; a full table just stops recording.
#ifndef OWN_CHANGE_TTL
	#define OWN_CHANGE_TTL	10
#endif
#define OWN_CHANGE_MAX		100000
static khash_t(own_changes) *own_changes_table = NULL;

// which peer the change being applied right now came from (set around handleMessage), -1 outside of it
static int current_origin = -1;
// notifyEvent() does not send to this peer (-1 = everybody)
static int notify_skip_host = -1;

static void ownKey(char *out, size_t size, char kind, const char *path) {
	snprintf(out, size, "%c%s", kind, path);
}

void markOwnChange(char kind, const char *full_path) {
	char key_buf[MAX_PATH + 2];
	ownKey(key_buf, sizeof(key_buf), kind, full_path);
	if (!own_changes_table) {
		own_changes_table = kh_init(own_changes);
		if (!own_changes_table)
			return;
	}
	khint_t k = kh_get(own_changes, own_changes_table, key_buf);
	if (k != kh_end(own_changes_table)) {
		// the same path changed again before the first event was processed (a file written twice in a row):
		// every change produces its own event, so every change needs its own record
		struct own_change *oc = &kh_value(own_changes_table, k);
		if (oc->count < OWN_CHANGE_QUEUE)
			oc->origins[oc->count] = current_origin;
		oc->count ++;
		oc->when = time(NULL);
		return;
	}
	if (kh_size(own_changes_table) >= OWN_CHANGE_MAX)
		return;
	char *key = strdup(key_buf);
	if (!key)
		return;
	int absent;
	k = kh_put(own_changes, own_changes_table, key, &absent);
	if (!absent) {
		free(key);
		return;
	}
	struct own_change *oc = &kh_value(own_changes_table, k);
	memset(oc, 0, sizeof(*oc));
	for (int i = 0; i < OWN_CHANGE_QUEUE; i ++)
		oc->origins[i] = -1;
	oc->origins[0] = current_origin;
	oc->count = 1;
	oc->when = time(NULL);
}

// 1 = this event is the echo of a change we made ourselves (the record is used up); *origin = who asked for it
int takeOwnChange(char kind, const char *full_path, int *origin) {
	if (origin)
		*origin = -1;
	if (!own_changes_table)
		return 0;
	char key_buf[MAX_PATH + 2];
	ownKey(key_buf, sizeof(key_buf), kind, full_path);
	khint_t k = kh_get(own_changes, own_changes_table, key_buf);
	if (k == kh_end(own_changes_table))
		return 0;
	struct own_change *oc = &kh_value(own_changes_table, k);
	int fresh = (time(NULL) - oc->when <= OWN_CHANGE_TTL);
	if ((fresh) && (origin))
		*origin = oc->origins[0];
	if ((fresh) && (oc->count > 1)) {
		// one event accounted for, more to come: move up the queue
		for (int i = 0; i < OWN_CHANGE_QUEUE - 1; i ++)
			oc->origins[i] = oc->origins[i + 1];
		oc->origins[OWN_CHANGE_QUEUE - 1] = -1;
		oc->count --;
		return 1;
	}
	free((char *)kh_key(own_changes_table, k));
	kh_del(own_changes, own_changes_table, k);
	return fresh;
}

void pruneOwnChanges(void) {
	if (!own_changes_table)
		return;
	time_t now = time(NULL);
	khint_t k;
	for (k = kh_begin(own_changes_table); k != kh_end(own_changes_table); ++ k) {
		if ((kh_exist(own_changes_table, k)) && (now - kh_value(own_changes_table, k).when > OWN_CHANGE_TTL)) {
			free((char *)kh_key(own_changes_table, k));
			kh_del(own_changes, own_changes_table, k);
		}
	}
}

int remove_skip_event(const char *full_path) {
	struct stat buf;
	if (lstat(full_path, &buf))
		return 0;

	khint_t k = kh_get(inotify_ignore, ignore_io, buf.st_ino);
	if ((k != kh_end(ignore_io)) && (kh_exist(ignore_io, k))) {
		kh_del(inotify_ignore, ignore_io, k); 
		return 1;
	}
	return 0;
}

// ignore_io maps inode -> mtime of files we wrote ourselves. Entries of deleted files are never removed by the event
// handlers (the file is gone, there is no inode left to look up), so the table only grows. Periodically drop the
// entries whose inode no longer exists in the sync tree (this also stops a recycled inode number from inheriting
// a stale mtime).
static khint_t ignore_io_prune_at = IGNORE_IO_PRUNE_MIN;

// Every inode that exists in the tree, at any depth (the depth is bounded by the path length: names that do not
// fit MAX_PATH are skipped). The path buffer is on the heap so that a deep tree cannot exhaust the stack.
// Returns -1 only if memory ran out: the set is then incomplete and must not be used for pruning.
static int collectInodes(const char *path, khash_t(inotify_ignore) *live) {
	if (pathDepth(path) >= MAX_SYNC_DEPTH)
		return 0;
	DIR *dir = opendir(path);
	if (!dir)
		return 0;

	char *child = (char *)malloc(MAX_PATH);
	if (!child) {
		closedir(dir);
		return -1;
	}

	int err = 0;
	struct dirent *file;
	while ((!err) && ((file = readdir(dir)))) {
		if (file->d_name[0] == '.')
			continue;
		int n = snprintf(child, MAX_PATH, "%s/%s", path, file->d_name);
		if ((n < 0) || (n >= MAX_PATH))
			continue;
		struct stat st;
		if (lstat(child, &st))
			continue;
		int absent;
		kh_put(inotify_ignore, live, st.st_ino, &absent);
		if ((st.st_mode & S_IFMT) == S_IFDIR)
			err = collectInodes(child, live);
	}
	free(child);
	closedir(dir);
	return err;
}

void pruneSkipEvents(void) {
	if ((!ignore_io) || (!root_path) || (kh_size(ignore_io) < ignore_io_prune_at))
		return;

	khash_t(inotify_ignore) *live = kh_init(inotify_ignore);
	if (!live)
		return;
	if (collectInodes(root_path, live)) {
		kh_destroy(inotify_ignore, live);
		return;
	}

	khint_t before = kh_size(ignore_io);
	khint_t k;
	for (k = kh_begin(ignore_io); k != kh_end(ignore_io); ++ k) {
		if (!kh_exist(ignore_io, k))
			continue;
		if (kh_get(inotify_ignore, live, kh_key(ignore_io, k)) == kh_end(live))
			kh_del(inotify_ignore, ignore_io, k);
	}
	kh_destroy(inotify_ignore, live);

	// next pass when the table has doubled again
	ignore_io_prune_at = kh_size(ignore_io) * 2;
	if (ignore_io_prune_at < IGNORE_IO_PRUNE_MIN)
		ignore_io_prune_at = IGNORE_IO_PRUNE_MIN;
	DEBUG_PRINT("pruned skip table: %u -> %u entries\n", (unsigned int)before, (unsigned int)kh_size(ignore_io));
}

int addToBuffer(struct doops_loop *loop, struct remote_client *host, int socket, unsigned char *buffer, int len) {
	if (!host)
		return -1;

	if (len <= 0)
		return len;

	// a peer that does not drain its connection must not make us queue data without bound
	// (the caller drops the connection on failure; 64-bit math: pending + len can exceed INT_MAX)
	long long pending = (host->sock == socket) ? host->write_buffer_len : host->write_buffer_len_a;
	if (pending + len > WRITE_BUFFER_MAX) {
		DEBUG_PRINT("send buffer limit exceeded (%lld bytes pending): dropping slow peer %s\n", pending, host->hostname);
		return -1;
	}

	if (host->sock == socket) {
		unsigned char *write_buffer = (unsigned char *)realloc(host->write_buffer, host->write_buffer_len + len);
		if (!write_buffer) {
			free(host->write_buffer);
			host->write_buffer = NULL;
			host->write_buffer_len = 0;
			return -1;
		}

		host->write_buffer = write_buffer;
		memcpy(host->write_buffer + host->write_buffer_len, buffer, len);
		host->write_buffer_len += len;
	} else {
		unsigned char *write_buffer = (unsigned char *)realloc(host->write_buffer_a, host->write_buffer_len_a + len);
		if (!write_buffer) {
			free(host->write_buffer_a);
			host->write_buffer_a = NULL;
			host->write_buffer_len_a = 0;
			return -1;
		}

		host->write_buffer_a = write_buffer;
		memcpy(host->write_buffer_a + host->write_buffer_len_a, buffer, len);
		host->write_buffer_len_a += len;
	}

	loop_resume_write_io(loop, socket);
	return len;
}

// Lookup only. The "connect pending" state is NOT changed here: it is cleared
// once the outgoing socket is really writable/readable (see loop_on_write and receiveData).
struct remote_client *findHost(int sock) {
	int i;
	if (sock <= 0)
		return NULL;

	for (i = 0; i < clients; i ++) {
		if ((hosts[i].sock == sock) || (hosts[i].sock_accept == sock)) {
			hosts[i].timestamp = time(NULL);
			return &hosts[i];
		}
	}

	return NULL;
}

void closeSocket(int sock) {
	if (sock <= 0)
		return;

	int i;
	for (i = 0; i < clients; i ++) {
		if (hosts[i].sock == sock) {
			hosts[i].sock = 0;
			free(hosts[i].write_buffer);
			hosts[i].write_buffer = 0;
			hosts[i].write_buffer_len = 0;
			hosts[i].have_key = 0;
			hosts[i].connect_request = 0;
			free(hosts[i].rx.buf);
			memset(&hosts[i].rx, 0, sizeof(hosts[i].rx));
			crypto_wipe(&hosts[i].ses, sizeof(hosts[i].ses));
			break;
		}
		if (hosts[i].sock_accept == sock) {
			hosts[i].sock_accept = 0;
			free(hosts[i].write_buffer_a);
			hosts[i].write_buffer_a = 0;
			hosts[i].write_buffer_len_a = 0;
			hosts[i].have_key_a = 0;
			free(hosts[i].rx_a.buf);
			memset(&hosts[i].rx_a, 0, sizeof(hosts[i].rx_a));
			crypto_wipe(&hosts[i].ses_a, sizeof(hosts[i].ses_a));
			break;
		}
	}
#ifndef _WIN32
	close(sock);
#else
	closesocket(sock);
#endif
	DEBUG_PRINT("remove socket\n");
}

static int randomBytes(unsigned char *out, size_t len) {
#ifdef _WIN32
	HCRYPTPROV h = 0;
	if (!CryptAcquireContext(&h, 0, 0, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
		return -1;
	BOOL ok = CryptGenRandom(h, (DWORD)len, out);
	CryptReleaseContext(h, 0);
	return ok ? 0 : -1;
#else
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0) { perror("open"); return -1; }
	size_t got = 0;
	while (got < len) {
		ssize_t n = read(fd, out + got, len - got);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) { close(fd); return -1; }
		got += n;
	}
	close(fd);
	return 0;
#endif
}

// ---- authenticated sessions ----------------------------------------------------------------------------------
//
// Every TCP connection starts with one HELLO frame in each direction:
//
//   "CPH2" | role (0 initiator / 1 responder) | ephemeral X25519 public key (32) | random nonce (32) | signature (64)
//
// signed with the shared network key (so only holders of that key can present a session key: an address alone is
// not enough). From both HELLOs each side derives
//   session id = H(E_init, N_init, E_resp, N_resp)      (fresh for every connection, on both sides' say)
//   one key per direction from X25519(ephemeral keys) and the session id
// Every later message is   counter(8) | ChaCha20(direction key, nonce = counter) ciphertext | signature(64)
// where the signature (network key) covers H(session id, sender role, counter, ciphertext). Consequently:
//   - a message recorded on another connection fails (other session id)
//   - a message repeated or reordered on this connection fails (counter is strictly sequential)
//   - a message bounced back to its sender fails (other direction, other key)
//   - a HELLO bounced back (role / own key) or replayed (no matching signature over a fresh session) is useless
//
// The frame length (4 bytes, big endian) is not authenticated by itself: tampering with it makes the following
// signature check fail or the connection die, never yields a message.

#define NONCE_SIZE	8		// the message counter travels in the place of the old random nonce
#define HELLO_SIZE	133		// 4 + 1 + 32 + 32 + 64
#define HELLO_MAGIC	"CPH2"

// Key modes. Default: ONE shared key pair, copied to every node; anything signed with it is accepted from any host
// (a node holding the key can act as any other node). --peer-keys: every node has its OWN key pair, and each
// --host is pinned to the public key of that peer; a HELLO is accepted only if it names exactly that key and is
// signed with it, and every later message is verified with it too. Nobody can speak for another node, and an
// address alone gets an attacker nothing. The two modes cannot talk to each other (different HELLO).
//   peer-keys HELLO:  "CPK2" | role | ephemeral key (32) | nonce (32) | signer's public key (32) | signature (64)
#define HELLO_SIZE_PEER	165		// 4 + 1 + 32 + 32 + 32 + 64
#define HELLO_MAGIC_PEER	"CPK2"
#define HELLO_SIZE_MAX		HELLO_SIZE_PEER
static int peer_keys = 0;
static unsigned int helloSize(void) { return peer_keys ? HELLO_SIZE_PEER : HELLO_SIZE; }
static void keyHex(const unsigned char *k, char out[65]) {
	static const char digits[] = "0123456789abcdef";
	int i;
	for (i = 0; i < 32; i ++) {
		out[i * 2] = digits[k[i] >> 4];
		out[i * 2 + 1] = digits[k[i] & 15];
	}
	out[64] = 0;
}
// 64 hex characters -> 32 bytes (0 on success)
static int parseKeyHex(const char *hex, unsigned char out[32]) {
	int i;
	if (strlen(hex) != 64)
		return -1;
	for (i = 0; i < 64; i ++) {
		char c = hex[i];
		int v = ((c >= '0') && (c <= '9')) ? c - '0' : ((c >= 'a') && (c <= 'f')) ? c - 'a' + 10 : ((c >= 'A') && (c <= 'F')) ? c - 'A' + 10 : -1;
		if (v < 0)
			return -1;
		if (i & 1)
			out[i / 2] |= (unsigned char)v;
		else
			out[i / 2] = (unsigned char)(v << 4);
	}
	return 0;
}

static void putLE64(unsigned char *out, uint64_t v) {
	int i;
	for (i = 0; i < 8; i ++)
		out[i] = (unsigned char)(v >> (8 * i));
}

static uint64_t getLE64(const unsigned char *in) {
	uint64_t v = 0;
	int i;
	for (i = 0; i < 8; i ++)
		v |= ((uint64_t)in[i]) << (8 * i);
	return v;
}

// signer = NULL: shared-key HELLO. Otherwise the signer's public key is part of what is signed (own label).
static void helloDigest(unsigned char out[64], int role, const unsigned char pub[32], const unsigned char nonce[32], const unsigned char *signer) {
	static const char label[] = "carbonpaper v2 hello";
	static const char label_peer[] = "carbonpaper v2 hello (node key)";
	unsigned char r = (unsigned char)role;
	crypto_blake2b_ctx c;
	crypto_blake2b_init(&c, 64);
	if (signer)
		crypto_blake2b_update(&c, (const uint8_t *)label_peer, sizeof(label_peer) - 1);
	else
		crypto_blake2b_update(&c, (const uint8_t *)label, sizeof(label) - 1);
	crypto_blake2b_update(&c, &r, 1);
	crypto_blake2b_update(&c, pub, 32);
	crypto_blake2b_update(&c, nonce, 32);
	if (signer)
		crypto_blake2b_update(&c, signer, 32);
	crypto_blake2b_final(&c, out);
}

static void messageDigest(unsigned char out[64], const unsigned char id[32], int sender_role, uint64_t ctr, const unsigned char *ct, size_t ct_size) {
	static const char label[] = "carbonpaper v2 message";
	unsigned char r = (unsigned char)sender_role;
	unsigned char c8[8];
	putLE64(c8, ctr);
	crypto_blake2b_ctx c;
	crypto_blake2b_init(&c, 64);
	crypto_blake2b_update(&c, (const uint8_t *)label, sizeof(label) - 1);
	crypto_blake2b_update(&c, id, 32);
	crypto_blake2b_update(&c, &r, 1);
	crypto_blake2b_update(&c, c8, 8);
	crypto_blake2b_update(&c, ct, ct_size);
	crypto_blake2b_final(&c, out);
}

// Fresh ephemeral key + nonce for this connection, and the signed HELLO that announces them.
static int sessionStart(struct session *ses, int role, unsigned char *hello, const unsigned char private_key[64]) {
	crypto_wipe(ses, sizeof(*ses));
	unsigned char seed[32];
	if ((randomBytes(seed, 32)) || (randomBytes(ses->nonce, 32)))
		return -1;
	crypto_blake2b(ses->eph_priv, 32, seed, 32);
	crypto_wipe(seed, sizeof(seed));
	crypto_x25519_public_key(ses->eph_pub, ses->eph_priv);
	ses->role = role;
	ses->active = 1;

	unsigned char digest[64];
	memcpy(hello, peer_keys ? HELLO_MAGIC_PEER : HELLO_MAGIC, 4);
	hello[4] = (unsigned char)role;
	memcpy(hello + 5, ses->eph_pub, 32);
	memcpy(hello + 37, ses->nonce, 32);
	if (peer_keys) {
		memcpy(hello + 69, private_key + 32, 32);		// our own public key: who signs this
		helloDigest(digest, role, ses->eph_pub, ses->nonce, hello + 69);
		crypto_eddsa_sign(hello + 101, private_key, digest, 64);
	} else {
		helloDigest(digest, role, ses->eph_pub, ses->nonce, NULL);
		crypto_eddsa_sign(hello + 69, private_key, digest, 64);
	}
	return 0;
}

// Verify the peer's HELLO and derive the session keys. Returns 0 when the session is established, -2 when (peer-keys
// mode) the HELLO is for a different signer than the one this host is pinned to, -1 for anything else.
// public_key: the shared key, or in peer-keys mode the key this peer must sign with.
static int sessionAccept(struct session *ses, const unsigned char *hello, const unsigned char public_key[32]) {
	if ((!ses->active) || (ses->established))
		return -1;
	if (memcmp(hello, peer_keys ? HELLO_MAGIC_PEER : HELLO_MAGIC, 4))
		return -1;

	int peer_role = hello[4];
	if (peer_role != 1 - ses->role)		// a HELLO of our own role (e.g. our own one reflected) is never valid
		return -1;

	const unsigned char *peer_pub = hello + 5;
	const unsigned char *peer_nonce = hello + 37;
	unsigned char digest[64];
	if (peer_keys) {
		if (memcmp(hello + 69, public_key, 32))		// not the key this host is configured with
			return -2;
		helloDigest(digest, peer_role, peer_pub, peer_nonce, hello + 69);
		if (crypto_eddsa_check(hello + 101, public_key, digest, 64))
			return -1;
	} else {
		helloDigest(digest, peer_role, peer_pub, peer_nonce, NULL);
		if (crypto_eddsa_check(hello + 69, public_key, digest, 64))
			return -1;
	}
	if ((!memcmp(peer_pub, ses->eph_pub, 32)) || (!memcmp(peer_nonce, ses->nonce, 32)))
		return -1;

	unsigned char shared[32], acc = 0;
	int i;
	crypto_x25519(shared, ses->eph_priv, peer_pub);
	for (i = 0; i < 32; i ++)
		acc |= shared[i];
	if (!acc)					// low-order point
		return -1;

	// session id and keys, with the initiator's values always first
	const unsigned char *e_i = (ses->role == 0) ? ses->eph_pub : peer_pub;
	const unsigned char *n_i = (ses->role == 0) ? ses->nonce : peer_nonce;
	const unsigned char *e_r = (ses->role == 0) ? peer_pub : ses->eph_pub;
	const unsigned char *n_r = (ses->role == 0) ? peer_nonce : ses->nonce;

	static const char id_label[] = "carbonpaper v2 session";
	static const char key_label[] = "carbonpaper v2 keys";
	unsigned char id_in[sizeof(id_label) - 1 + 128];
	memcpy(id_in, id_label, sizeof(id_label) - 1);
	memcpy(id_in + sizeof(id_label) - 1, e_i, 32);
	memcpy(id_in + sizeof(id_label) - 1 + 32, n_i, 32);
	memcpy(id_in + sizeof(id_label) - 1 + 64, e_r, 32);
	memcpy(id_in + sizeof(id_label) - 1 + 96, n_r, 32);
	crypto_blake2b(ses->id, 32, id_in, sizeof(id_in));

	unsigned char key_in[sizeof(key_label) - 1 + 64], keys[64];
	memcpy(key_in, key_label, sizeof(key_label) - 1);
	memcpy(key_in + sizeof(key_label) - 1, shared, 32);
	memcpy(key_in + sizeof(key_label) - 1 + 32, ses->id, 32);
	crypto_blake2b(keys, 64, key_in, sizeof(key_in));

	memcpy(ses->send_key, keys + ((ses->role == 0) ? 0 : 32), 32);	// initiator -> responder uses keys[0..32)
	memcpy(ses->recv_key, keys + ((ses->role == 0) ? 32 : 0), 32);
	ses->send_ctr = 0;
	ses->recv_ctr = 0;
	ses->established = 1;

	crypto_wipe(shared, sizeof(shared));
	crypto_wipe(key_in, sizeof(key_in));
	crypto_wipe(keys, sizeof(keys));
	crypto_wipe(ses->eph_priv, sizeof(ses->eph_priv));
	return 0;
}

// ct = counter(8) | ciphertext(size) | signature(64)
int encryptSign(struct session *ses, const unsigned char *pt, unsigned char *ct, int size, const unsigned char private_key[64]) {
	if ((!ses->established) || (ses->send_ctr == UINT64_MAX))
		return -1;

	uint64_t ctr = ses->send_ctr ++;
	putLE64(ct, ctr);
	crypto_chacha20_djb(ct + NONCE_SIZE, pt, size, ses->send_key, ct, 0);

	unsigned char digest[64];
	messageDigest(digest, ses->id, ses->role, ctr, ct + NONCE_SIZE, size);
	crypto_eddsa_sign(ct + NONCE_SIZE + size, private_key, digest, 64);
	return NONCE_SIZE + size + 64;
}

// Authenticity + freshness check only (no decryption, no allocation): the counter must be exactly the next one
// expected from the peer, and the signature must cover this session, the peer's direction and that counter.
// On success the counter advances (a message can be accepted once).
static int verifyMessage(struct session *ses, const unsigned char *ct, int size, const unsigned char public_key[32]) {
	if ((!ses->established) || (size <= NONCE_SIZE + 64))
		return -1;

	uint64_t ctr = getLE64(ct);
	if (ctr != ses->recv_ctr)
		return -1;

	unsigned char digest[64];
	messageDigest(digest, ses->id, 1 - ses->role, ctr, ct + NONCE_SIZE, size - NONCE_SIZE - 64);
	if (crypto_eddsa_check(ct + size - 64, public_key, digest, 64))
		return -1;

	ses->recv_ctr ++;
	return 0;
}

// Only after verifyMessage() succeeded.
static int decryptMessage(struct session *ses, const unsigned char *ct, unsigned char *pt, int size) {
	int body = size - NONCE_SIZE - 64;
	if (body <= 0)
		return -1;
	crypto_chacha20_djb(pt, ct + NONCE_SIZE, body, ses->recv_key, ct, 0);
	return body;
}

int sendData(struct doops_loop *loop, struct remote_client *host, int socket, const unsigned char *data, int len, unsigned char public_key[32], unsigned char private_key[64], unsigned char local_public_key[32], unsigned char local_private_key[32], unsigned char remote_public_key[32], khash_t(fd_to_name) *hash_table) {
	if ((socket == host->sock) ? !host->have_key : !host->have_key_a) {
		// silently skip until the key arrives
		return 0;
	}
	
	int msg_size = len + NONCE_SIZE + sizeof(int) + 64;
	unsigned char *buffer = (unsigned char *)malloc(msg_size);
	if (!buffer) {
		perror("malloc");
		loop_remove_io(loop, socket);
		closeSocket(socket);
		return -1;
	}

	*(int *)buffer = htonl(msg_size - sizeof(int));

	struct session *ses = (socket == host->sock) ? &host->ses : &host->ses_a;
	if (encryptSign(ses, data, buffer + sizeof(int), len, private_key) <= 0) {
		DEBUG_PRINT("encryption error\n");
		free(buffer);
		loop_remove_io(loop, socket);
		closeSocket(socket);
		return -1;		
	}

	if (addToBuffer(loop, host, socket, buffer, msg_size) < 0) {
		loop_remove_io(loop, socket);
		closeSocket(socket);
		free(buffer);
		return -1;
	}

	free(buffer);
	return msg_size;
}

// Messages are newline separated text and the path is the last field: a name containing a line break would end
// the record early and let the rest of the name be read as further records ("injected" events / list entries).
static int syncNameOk(const char *rel) {
	for (; *rel; rel ++)
		if ((*rel == '\n') || (*rel == '\r'))
			return 0;
	return 1;
}

int notifyEvent(struct doops_loop *loop, char *path, const char *event_type, unsigned char public_key[32], unsigned char private_key[64], unsigned char local_public_key[32], unsigned char local_private_key[32], khash_t(fd_to_name) *hash_table) {
	struct stat buf;
	if (lstat(path, &buf)) {
		if (strcmp(event_type, "deleted")) {
			perror("lstat");
			return -1;
		}
		memset(&buf, 0, sizeof(buf));
		// the file is gone: advertise the time of the deletion so that the peer
		// does not remove a file it has modified after this moment
		buf.st_mtime = time(NULL);
	}
	if (!syncNameOk((char *)path + root_path_len + 1)) {
		DEBUG_PRINT("not announced (line break in the name)\n");
		return 0;
	}
	unsigned char buffer[MAX_PATH * 2];
	int size = snprintf((char *)buffer, MAX_PATH * 2, "DESC\n%s:%lld.%lld:%o:%s\n", event_type, (long long)buf.st_mtime, (long long)buf.st_size, buf.st_mode, (char *)path + root_path_len + 1);
	if ((size < 0) || (size >= MAX_PATH * 2))
		return -1;	
	int i = 0;
	for (i = 0; i < clients; i ++) {
		if (i == notify_skip_host)		// the peer this change came from already has it
			continue;
		// only use a connection once its key has arrived, otherwise the event is silently dropped
		if ((hosts[i].sock > 0) && (!hosts[i].connect_request) && (hosts[i].have_key))
			sendData(loop, &hosts[i], hosts[i].sock, buffer, size, public_key, private_key, local_public_key, local_private_key, hosts[i].public_key, hash_table);
		else
		if ((hosts[i].sock_accept > 0) && (hosts[i].have_key_a))
			sendData(loop, &hosts[i], hosts[i].sock_accept, buffer, size, public_key, private_key, local_public_key, local_private_key, hosts[i].public_key, hash_table);
	}
	return 0;
}

// Register (wd -> path). Keeps exactly one entry per path and one per watch descriptor:
// - re-registering a path under a new wd (inode replaced) drops the stale old-wd entry
// - re-registering a wd under a new path (directory moved) drops the stale old path
static void tableSet(khash_t(fd_to_name) *hash_table, int wd, const char *path) {
	int absent;
	khint_t k = kh_get(fd_to_name, hash_table, wd);
	if (k != kh_end(hash_table)) {
		char *old = kh_value(hash_table, k);
		if (strcmp(old, path)) {
			khint_t ok = kh_get(path_to_wd, path_map, old);
			if ((ok != kh_end(path_map)) && (kh_value(path_map, ok) == wd)) {
				free((char *)kh_key(path_map, ok));
				kh_del(path_to_wd, path_map, ok);
			}
		}
		free(old);
		kh_value(hash_table, k) = NULL;
	}

	khint_t pk = kh_get(path_to_wd, path_map, path);
	if (pk != kh_end(path_map)) {
		int oldwd = kh_value(path_map, pk);
		if (oldwd != wd) {
			khint_t ok = kh_get(fd_to_name, hash_table, oldwd);
			if ((ok != kh_end(hash_table)) && (kh_value(hash_table, ok)) && (!strcmp(kh_value(hash_table, ok), path))) {
				free(kh_value(hash_table, ok));
				kh_del(fd_to_name, hash_table, ok);
			}
		}
		kh_value(path_map, pk) = wd;
	} else {
		pk = kh_put(path_to_wd, path_map, strdup(path), &absent);
		kh_value(path_map, pk) = wd;
	}

	k = kh_put(fd_to_name, hash_table, wd, &absent);
	kh_value(hash_table, k) = strdup(path);
}

// forget a watch descriptor (called on IN_IGNORED, i.e. when the kernel dropped the watch)
static void tableForget(khash_t(fd_to_name) *hash_table, int wd) {
	khint_t k = kh_get(fd_to_name, hash_table, wd);
	if (k == kh_end(hash_table))
		return;

	char *path = kh_value(hash_table, k);
	if (path) {
		khint_t pk = kh_get(path_to_wd, path_map, path);
		// the path may already belong to a newer watch: leave that one alone
		if ((pk != kh_end(path_map)) && (kh_value(path_map, pk) == wd)) {
			free((char *)kh_key(path_map, pk));
			kh_del(path_to_wd, path_map, pk);
		}
		free(path);
	}
	kh_del(fd_to_name, hash_table, k);
}

#ifdef NO_INOTIFY
int watch(int inotify_fd, const char *path_buf, khash_t(fd_to_name) *hash_table, int flags) {
	static int virtual_fd_watch = -1;

	khint_t pk = kh_get(path_to_wd, path_map, path_buf);
	if (pk != kh_end(path_map))
		return kh_value(path_map, pk);

	int wd = virtual_fd_watch --;
	tableSet(hash_table, wd, path_buf);
	return wd;
}
#else
int watch(int inotify_fd, const char *path_buf, khash_t(fd_to_name) *hash_table, int flags) {
	if (pathDepth(path_buf) > MAX_SYNC_DEPTH) {
		DEBUG_PRINT("directory too deep, not watched\n");
		return -1;
	}
	int wd = inotify_add_watch(inotify_fd, path_buf, flags);
	if (wd >= 0) {
		tableSet(hash_table, wd, path_buf);
		return wd;
	} else
		perror("inotify_add_watch");
	return wd;
}
#endif

int deleteFileOrDirectoryNoEvent(int inotify_fd, const char *path_buf, khash_t(fd_to_name) *hash_table) {
	int err = 0;
	if (rmdir(path_buf))
		err = unlink(path_buf);
	return err;
}

// Parse a decimal mtime from the wire. 64-bit, so timestamps past 2038 survive (atoi() is limited to int).
// Stops at the first non-digit ('.' separates the size), returns 0 on garbage. Older peers send the same
// decimal text (as an unsigned 32-bit value), so this stays wire-compatible.
static time_t parseMtime(const char *s) {
	return (time_t)strtoll(s, NULL, 10);
}

// A peer decides the permission bits (rwx for user / group / other) of what it syncs to us, and nothing else:
// setuid, setgid and sticky bits are never taken from the wire (a peer must not be able to create privileged files
// or setgid directories on this machine). The file type bits (S_IFMT) are kept: they say what the entry is.
#define PEER_PERM_MASK	0777
#define LOCAL_SPECIAL_BITS	07000

// Permissions to apply when a peer changes the mode of a file we already have. Only the rwx bits come from the peer.
// Special bits of a regular file are dropped: a peer must not be able to widen who can run, or write, a file that
// a local admin made setuid / setgid (04755 + peer "0777" would otherwise give a world-writable setuid file).
// Directories keep theirs: setgid (group inheritance) and sticky (protects shared directories) are harmless there.
static mode_t chmodTarget(mode_t wire_mode, mode_t local_mode) {
	mode_t perm = wire_mode & PEER_PERM_MASK;
	if (S_ISDIR(local_mode))
		perm |= local_mode & LOCAL_SPECIAL_BITS;
	return perm;
}

static mode_t peerMode(unsigned int wire_mode) {
	return (mode_t)((wire_mode & S_IFMT) | (wire_mode & PEER_PERM_MASK));
}

// Remove a file, a symlink or a whole directory tree on behalf of a peer's "deleted" event
// (a renamed / moved-away directory is announced as a single delete of the old name, and it is not empty on this side).
// - entries modified after deleted_at are kept (and so are the directories that still contain them)
// - hidden entries (not synced) are never touched
// - symlinks are removed, never followed
static int removeTreeNoEvent(const char *path, time_t deleted_at) {
	struct stat st;
	if (lstat(path, &st))
		return 0;
	if (pathDepth(path) > MAX_SYNC_DEPTH)		// (a peer cannot create such a tree: this only guards the recursion)
		return -1;

	if ((st.st_mode & S_IFMT) != S_IFDIR) {
		if ((deleted_at) && (st.st_mtime > deleted_at))
			return -1;
		int r = unlink(path);
		if (!r)
			markOwnChange('D', path);
		return r;
	}

	DIR *dir = opendir(path);
	if (dir) {
		struct dirent *file;
		char child[MAX_PATH];
		while ((file = readdir(dir))) {
			if (file->d_name[0] == '.')
				continue;
			int n = snprintf(child, sizeof(child), "%s/%s", path, file->d_name);
			if ((n < 0) || (n >= (int)sizeof(child)))
				continue;
			removeTreeNoEvent(child, deleted_at);
		}
		closedir(dir);
	}
	int r = rmdir(path);
	if (!r)
		markOwnChange('D', path);
	return r;
}

int mkFullDir(int inotify_fd, const char *filename_with_path, khash_t(fd_to_name) *hash_table) {
	char full_path[MAX_PATH];

	snprintf(full_path, MAX_PATH, "%s", filename_with_path);

	char *dir = full_path;
	char *name = dir;
	// ignore last part (filename)
	int last_err = 0;
	while ((dir) && (dir[0])) {
		char *dir_old = dir;
		dir = strchr(dir, '/');
		if (!dir)
			dir = strchr(dir_old, '\\');
		
		if (!dir)
			break;

		dir[0] = 0;

#ifdef _WIN32
		last_err = mkdir(full_path);
#else
		last_err = mkdir(full_path, S_IRWXU);
#endif
		if (!last_err) {
			markOwnChange('C', full_path);
			struct utimbuf times;
			times.actime = 0;
			times.modtime = 0;
			utime(name, &times);

			watch(inotify_fd, full_path, hash_table, INOTIFY_FLAGS);
		}

		dir[0] = '/';
		dir ++;
	}
	
	return last_err;
}

int renameFileOrDirectoryNoEvent(int inotify_fd, const char *from, const char *to, khash_t(fd_to_name) *hash_table) {
	// rename() replaces an existing file or symlink atomically: nobody ever sees the name missing, and the kernel
	// reports no delete. Only something that cannot be replaced (a directory in the way) is removed first.
	int err = rename(from, to);
	if (err) {
		if ((!rmdir(to)) || (!unlink(to)))
			markOwnChange('R', to);	// its removal will be reported: an artifact of the replacement, not news
		err = rename(from, to);
	}
	if (err) {
		mkFullDir(inotify_fd, to, hash_table);
		err = rename(from, to);
	}
	if (err)
		DEBUG_PRINT("rename %s to %s error: %s\n", from, to, strerror(errno));
	return err;
}

// Only directories are watched (the directory watch already reports events for its children).
// The advertised file set (LIST) is built by walking the tree, see list().
int scan_directory(int inotify_fd, const char *path, khash_t(fd_to_name) *hash_table) {
	if (pathDepth(path) >= MAX_SYNC_DEPTH)
		return 0;
	DIR *dir = opendir(path);
	if (!dir) {
		perror("opendir");
		return -1;
	}

	char path_buf[MAX_PATH];
	struct dirent *file;

	while ((file = readdir(dir))) {
		// skip ., .., and hidden files (begining with .)
		if ((!file->d_name) || (file->d_name[0] == '.'))
			continue;

		// a name that does not fit is cut short, and the cut-short path is an ancestor of this very directory:
		// following it would recurse forever
		int n = snprintf(path_buf, sizeof(path_buf), "%s/%s", path, file->d_name);
		if ((n < 0) || (n >= (int)sizeof(path_buf))) {
			DEBUG_PRINT("path too long, not scanned\n");
			continue;
		}
		struct stat buf;
		if (lstat(path_buf, &buf)) {
			perror("lstat");
			continue;
		}

		if ((buf.st_mode & S_IFMT) == S_IFDIR) {
			watch(inotify_fd, path_buf, hash_table, INOTIFY_FLAGS);
			scan_directory(inotify_fd, path_buf, hash_table);
		}
	}
	closedir(dir);
	return 0;
}

// Announce the whole content of a directory (used when a populated directory
// is created / moved into the sync root: the directory event alone would only create an empty dir on the peer).
static void notifyTree(struct doops_loop *loop, const char *path, unsigned char public_key[32], unsigned char private_key[64], unsigned char local_public_key[32], unsigned char local_private_key[32], khash_t(fd_to_name) *hash_table) {
	if (pathDepth(path) >= MAX_SYNC_DEPTH)
		return;
	DIR *dir = opendir(path);
	if (!dir)
		return;

	char path_buf[MAX_PATH];
	struct dirent *file;

	while ((file = readdir(dir))) {
		if ((!file->d_name) || (file->d_name[0] == '.'))
			continue;

		int n = snprintf(path_buf, sizeof(path_buf), "%s/%s", path, file->d_name);
		if ((n < 0) || (n >= (int)sizeof(path_buf)))
			continue;

		struct stat buf;
		if (lstat(path_buf, &buf))
			continue;

		if ((buf.st_mode & S_IFMT) == S_IFDIR) {
			notifyEvent(loop, path_buf, "created", public_key, private_key, local_public_key, local_private_key, hash_table);
			notifyTree(loop, path_buf, public_key, private_key, local_public_key, local_private_key, hash_table);
		} else
		if ((IS_SYNC_FILE(buf.st_mode)) && (buf.st_size <= MAX_FILESIZE)) {
			notifyEvent(loop, path_buf, "created", public_key, private_key, local_public_key, local_private_key, hash_table);
		}
	}
	closedir(dir);
}

void clearCache(char **to_delete, int *to_delete_files, const char *path_buf) {
	int i;
	int j;
	for (i = 0; i < *to_delete_files; i ++) {
		if (!strcmp(to_delete[i], path_buf)) {
			DEBUG_PRINT("clear cache [%s]\n", path_buf);
			free(to_delete[i]);
			for (j = i; j < *to_delete_files - 1; j ++)
				to_delete[j] = to_delete[j + 1];
			(*to_delete_files) --;
			to_delete[*to_delete_files] = 0;
			i --;
		}
	}
}

void notifyCache(struct doops_loop *loop, char **to_delete, int *to_delete_files, const char *method, unsigned char public_key[32], unsigned char private_key[64], unsigned char local_public_key[32], unsigned char local_private_key[32], khash_t(fd_to_name) *hash_table) {
	int i;
	for (i = 0; i < *to_delete_files; i ++) {
		DEBUG_PRINT("%s cache: %s\n", method, to_delete[i]);
		if (to_delete[i]) {
			notifyEvent(loop, to_delete[i], method, public_key, private_key, local_public_key, local_private_key, hash_table);
			free(to_delete[i]);
			to_delete[i] = 0;
		}
	}
	*to_delete_files = 0;
}

int addCache(char **to_delete, int *to_delete_files, int limit, const char *path_buf) {
	clearCache(to_delete, to_delete_files, path_buf);

	if (*to_delete_files < limit) {
		to_delete[(*to_delete_files) ++] = strdup(path_buf);
		return 1;
	}

	return 0;
}

#ifdef _WIN32
int consume(struct doops_loop *loop, char *path, HANDLE filechanged, OVERLAPPED *overlapped, char *change_buf, unsigned char public_key[32], unsigned char private_key[64], unsigned char local_public_key[32], unsigned char local_private_key[32], khash_t(fd_to_name) *hash_table) {
	if ((!overlapped) || (!change_buf))
		return -1;

	DWORD bytes_transferred;
	if ((!GetOverlappedResult(filechanged, overlapped, &bytes_transferred, FALSE)) || (!bytes_transferred)) {
		// buffer overflow (ERROR_NOTIFY_ENUM_DIR / 0 bytes): changes were lost, announce the whole tree instead
		DEBUG_PRINT("change buffer overflow, rescanning\n");
		notifyTree(loop, path, public_key, private_key, local_public_key, local_private_key, hash_table);
		return 0;
	}
	FILE_NOTIFY_INFORMATION *event = (FILE_NOTIFY_INFORMATION*)change_buf;
	char filename[MAX_PATH + 1];
	char full_path[MAX_PATH + 1];
	while (1) {
		DWORD name_len = event->FileNameLength / sizeof(wchar_t);

		int len = WideCharToMultiByte(CP_UTF8, 0, event->FileName, (int)name_len, filename, MAX_PATH, NULL, NULL);
		filename[len] = 0;
		int i;
		for (i = 0; i < len; i ++) {
			if (filename[i] == '\\')
				filename[i] = '/';
		}

		snprintf(full_path, sizeof(full_path), "%s/%s", path, filename);

		DEBUG_INFO("file %s changed\n", full_path);

		switch (event->Action) {
			case FILE_ACTION_ADDED:
				DEBUG_PRINT("created [%s]\n", full_path);
				notifyEvent(loop, full_path, "created", public_key, private_key, local_public_key, local_private_key, hash_table);
				{
					struct stat st;
					if ((!stat(full_path, &st)) && ((st.st_mode & S_IFMT) == S_IFDIR))
						notifyTree(loop, full_path, public_key, private_key, local_public_key, local_private_key, hash_table);
				}
				break;
			case FILE_ACTION_REMOVED:
				DEBUG_PRINT("deleted [%s]\n", full_path);
				if (enable_file_delete)
					notifyEvent(loop, full_path, "deleted", public_key, private_key, local_public_key, local_private_key, hash_table);
				break;
			case FILE_ACTION_MODIFIED:
				DEBUG_PRINT("written [%s]\n", full_path);
				notifyEvent(loop, full_path, "write", public_key, private_key, local_public_key, local_private_key, hash_table);
				break;
			case FILE_ACTION_RENAMED_OLD_NAME:
				DEBUG_PRINT("move (old name) [%s]\n", full_path);
				if (enable_file_delete)
					notifyEvent(loop, full_path, "deleted", public_key, private_key, local_public_key, local_private_key, hash_table);
				break;
			case FILE_ACTION_RENAMED_NEW_NAME:
				DEBUG_PRINT("move [%s]\n", full_path);
				notifyEvent(loop, full_path, "move", public_key, private_key, local_public_key, local_private_key, hash_table);
				{
					struct stat st;
					if ((!stat(full_path, &st)) && ((st.st_mode & S_IFMT) == S_IFDIR))
						notifyTree(loop, full_path, public_key, private_key, local_public_key, local_private_key, hash_table);
				}
				break;
		}
		if (event->NextEntryOffset) {
			*((uint8_t**)&event) += event->NextEntryOffset;
		} else {
			break;
		}
	}
	return 0;
}
#else
int consume(struct doops_loop *loop, int inotify_fd, const char *events, int length, unsigned char public_key[32], unsigned char private_key[64], unsigned char local_public_key[32], unsigned char local_private_key[32], khash_t(fd_to_name) *hash_table) {
	if (!events)
		return -1;

	char path_buf[MAX_PATH];
	struct stat buf;

	int i = 0;
	khint_t k;

	// deletes seen in this batch (so that "delete + re-create" can cancel out); grows as needed, nothing is dropped
	char **to_delete = NULL;
	int to_delete_files = 0;
	int to_delete_cap = 0;

	// the kernel's event queue overflowed: events were lost, the tree has to be rescanned afterwards
	int overflow = 0;

	char *to_sync[INOTIFY_CACHE];
	int to_sync_files = 0;

	while (i < length) {
		struct inotify_event *event = (struct inotify_event *)&events[i];

		if (event->mask & IN_Q_OVERFLOW) {
			overflow = 1;
			i += EVENT_SIZE + event->len;
			continue;
		}

		if (event->mask & IN_IGNORED) {
			// the kernel dropped this watch (directory removed / inode gone): forget it
			tableForget(hash_table, event->wd);
			i += EVENT_SIZE + event->len;
			continue;
		}

		k = kh_get(fd_to_name, hash_table, event->wd);
		if ((event->len) && (k != kh_end(hash_table) && (event->name[0] != '.'))) {
			// an event for a path that does not fit would be reported under a cut-short name, i.e. as a change to
			// some ancestor directory (a deleted file deep down would be announced as a deleted directory)
			int path_n = snprintf(path_buf, sizeof(path_buf), "%s/%s", kh_value(hash_table, k), event->name);
			if ((path_n < 0) || (path_n >= (int)sizeof(path_buf))) {
				DEBUG_PRINT("path too long, event ignored\n");
				i += EVENT_SIZE + event->len;
				continue;
			}
			if (((!lstat(path_buf, &buf)) || (event->mask & IN_DELETE) || (event->mask & IN_MOVED_TO) || (event->mask & IN_MOVED_FROM))) {
				// filename/dirname event->name

				// check if delete operation is cached
				clearCache(to_delete, &to_delete_files, path_buf);

				if (event->mask & IN_CREATE) {
					if (event->mask & IN_ISDIR) {
						watch(inotify_fd, path_buf, hash_table, INOTIFY_FLAGS);
						DEBUG_PRINT("created [%s]\n", path_buf);
						scan_directory(inotify_fd, path_buf, hash_table);
						// A directory a peer asked us to create is watched like any other, but it is not our news: it goes
						// to the other peers only (none with --no-relay).
						int origin = -1;
						int own = takeOwnChange('C', path_buf, &origin);
						if ((!own) || (!no_relay)) {
							notify_skip_host = own ? origin : -1;
							notifyEvent(loop, path_buf, "created", public_key, private_key, local_public_key, local_private_key, hash_table);
							// the directory may already have content (mkdir -p + copy, etc)
							notifyTree(loop, path_buf, public_key, private_key, local_public_key, local_private_key, hash_table);
							notify_skip_host = -1;
						}
					} else {
						if (buf.st_size > MAX_FILESIZE) {
							DEBUG_PRINT("file too big [%s]\n", path_buf);
							i += EVENT_SIZE + event->len;
							continue;
						}
						add_skip_event(path_buf);
						// a symlink never produces IN_CLOSE_WRITE: announce it right away, the peer pulls the link target
						if (IS_LNK(buf.st_mode))
							notifyEvent(loop, path_buf, "created", public_key, private_key, local_public_key, local_private_key, hash_table);
					}
				} else
				if (event->mask & (IN_DELETE | IN_MOVED_FROM)) {
					// IN_MOVED_FROM: the old name of a rename (or a move out of the tree) is gone: peers must drop it,
					// otherwise they keep it and hand it back to us at the next sync. The cache cancels the delete
					// if the same path shows up again in this batch (e.g. "mv f f~; write f").
					DEBUG_PRINT("%s [%s]\n", (event->mask & IN_DELETE) ? "deleted" : "moved from (old name)", path_buf);
					// (No remove_skip_event(path_buf) here: the entry is keyed by inode and the old inode is gone, so the
					// lookup by path can only ever find the NEW file when the path was re-created. That is exactly what an
					// overwrite from a peer does - unlink, then rename into place - and it would erase the record that
					// tells the following IN_MOVED_TO that this file is ours. Stale entries are pruned by pruneSkipEvents().)
					int origin = -1;
					// the removal of an entry that was in the way of a replacement is an artifact, not a delete
					int replaced = (event->mask & IN_DELETE) && (takeOwnChange('R', path_buf, &origin));
					// a delete a peer asked us to do: passed on to the other peers (none with --no-relay)
					int own_delete = (!replaced) && (event->mask & IN_DELETE) && (takeOwnChange('D', path_buf, &origin));
					if (own_delete) {
						if ((enable_file_delete) && (!no_relay)) {
							notify_skip_host = origin;
							notifyEvent(loop, path_buf, "deleted", public_key, private_key, local_public_key, local_private_key, hash_table);
							notify_skip_host = -1;
						}
					} else
					if ((enable_file_delete) && (!replaced)) {
						char *copy = strdup(path_buf);
						if ((copy) && (to_delete_files == to_delete_cap)) {
							int new_cap = to_delete_cap ? to_delete_cap * 2 : 64;
							char **grown = (char **)realloc(to_delete, sizeof(char *) * new_cap);
							if (grown) {
								to_delete = grown;
								to_delete_cap = new_cap;
							} else {
								free(copy);
								copy = NULL;
							}
						}
						if (copy)
							to_delete[to_delete_files ++] = copy;
						else
							// out of memory: no way to cache it, announce it right away
							notifyEvent(loop, path_buf, "deleted", public_key, private_key, local_public_key, local_private_key, hash_table);
					}
				} else
				if (event->mask & IN_CLOSE_WRITE) {
					DEBUG_PRINT("written [%s]\n", path_buf);
					// remove_skip_event(path_buf);

					if (buf.st_size > MAX_FILESIZE) {
						DEBUG_PRINT("file too big [%s]\n", path_buf);
						i += EVENT_SIZE + event->len;
						continue;
					}
					clearCache(to_sync, &to_sync_files, path_buf);
					// if (!addCache(to_sync, &to_sync_files, INOTIFY_CACHE, path_buf))
					notifyEvent(loop, path_buf, "write", public_key, private_key, local_public_key, local_private_key, hash_table);
				} else
				if (event->mask & IN_ATTRIB) {
					DEBUG_PRINT("attr [%s] changed\n", path_buf);
					// the echo of an attribute change we applied for a peer: pass it on to the others (not with
					// --no-relay). A record exists for it, which is what makes it ours.
					int origin = -1;
					if (takeOwnChange('A', path_buf, &origin)) {
						if ((!no_relay) && (!(event->mask & IN_ISDIR))) {
							notify_skip_host = origin;
							notifyEvent(loop, path_buf, "attr", public_key, private_key, local_public_key, local_private_key, hash_table);
							notify_skip_host = -1;
						}
						i += EVENT_SIZE + event->len;
						continue;
					}
					// one change often reports itself twice (utime, then chmod): the second report matches the ctime
					// that was recorded after our change and is skipped
					if (skip_event(path_buf)) {
						i += EVENT_SIZE + event->len;
						continue;
					}

					if (event->mask & IN_ISDIR) {
						watch(inotify_fd, path_buf, hash_table, INOTIFY_FLAGS);
						scan_directory(inotify_fd, path_buf, hash_table);
					} else {
						if (buf.st_size > MAX_FILESIZE) {
							DEBUG_PRINT("file too big [%s]\n", path_buf);
							i += EVENT_SIZE + event->len;
							continue;
						}
						add_skip_event(path_buf);
						// if (!addCache(to_sync, &to_sync_files, INOTIFY_CACHE, path_buf))
							notifyEvent(loop, path_buf, "attr", public_key, private_key, local_public_key, local_private_key, hash_table);
					}
				} else
				if (event->mask & IN_MOVED_TO) {
					// remove_skip_event(path_buf);
					int ours = 0;
					int origin = -1;
					if (event->mask & IN_ISDIR) {
						// same inode => same wd: tableSet() just updates the path of the moved directory
						watch(inotify_fd, path_buf, hash_table, INOTIFY_FLAGS);
						scan_directory(inotify_fd, path_buf, hash_table);
					} else {
						// A file we RECEIVED from a peer is written as ".sync.*" and renamed into place: this very event.
						// writeFileAuto() left a record for exactly this change (with the peer it came from), and each
						// event uses up one record: so "a record exists" is what makes the event ours - it is the peer's
						// file, not a local change. A user's own "mv" into the tree has no record and is announced to all.
						// (Not judged by the file's ctime: the path may by now hold another object, e.g. when the same
						// batch of events also replaced the file by a directory.)
						ours = takeOwnChange('M', path_buf, &origin);
						if (!ours)
							origin = -1;
						add_skip_event(path_buf);
					}
					int relay_skip = (ours) && (no_relay);
					DEBUG_PRINT("moved to [%s]%s\n", path_buf, relay_skip ? " (received from a peer, not announced)" : ((ours) && (origin >= 0)) ? " (received from a peer, passed on to the others)" : "");
					// if (!addCache(to_sync, &to_sync_files, INOTIFY_CACHE, path_buf))
					if (!relay_skip) {
						notify_skip_host = (ours) ? origin : -1;
						notifyEvent(loop, path_buf, "move", public_key, private_key, local_public_key, local_private_key, hash_table);
						notify_skip_host = -1;
					}
					if (event->mask & IN_ISDIR) {
						// a populated directory moved in: announce its content too
						notifyTree(loop, path_buf, public_key, private_key, local_public_key, local_private_key, hash_table);
					}
				}
			}
		}
		i += EVENT_SIZE + event->len;
	}
	notifyCache(loop, to_delete, &to_delete_files, "deleted", public_key, private_key, local_public_key, local_private_key, hash_table);
	free(to_delete);

	if (overflow) {
		// Events were lost (new directories never got a watch, written files were never announced).
		// Re-watch the tree and announce everything we have: peers fetch what is newer or missing.
		// (A delete that was lost cannot be recovered this way: there is no record of deletions.)
		DEBUG_PRINT("inotify queue overflow: events were lost, rescanning [%s]\n", root_path);
		scan_directory(inotify_fd, root_path, hash_table);
		notifyTree(loop, root_path, public_key, private_key, local_public_key, local_private_key, hash_table);
	}
	// notifyCache(loop, to_sync, &to_sync_files, "move", public_key, private_key, local_public_key, local_private_key, hash_table);

	return 0;
}
#endif

// ---- advertised file set -------------------------------------------------
// The LIST is built by walking the sync root, so it always reflects what is on disk
// (new files, renamed files, content of moved-in directories) and can never contain duplicates.

struct list_buf {
	char *data;
	int len;
	int cap;
};

static int list_append(struct list_buf *b, const struct stat *st, const char *rel) {
	if (!syncNameOk(rel)) {
		DEBUG_PRINT("not synced (line break in the name)\n");
		return 0;
	}
	if (b->len > MAX_MESSAGE - 0x100000) {
		DEBUG_PRINT("file list too big, truncated\n");
		return -1;
	}
	if (b->cap - b->len < MAX_PATH + 128) {
		int new_cap = b->cap + 1024 * 1024;
		char *new_data = (char *)realloc(b->data, new_cap);
		if (!new_data)
			return -1;
		b->data = new_data;
		b->cap = new_cap;
	}
	int n = snprintf(b->data + b->len, b->cap - b->len, "%lld.%lld:%o:%s\n", (long long)st->st_mtime, (long long)st->st_size, (unsigned int)st->st_mode, rel);
	if ((n < 0) || (n >= b->cap - b->len))
		return -1;
	b->len += n;
	return 0;
}

static int list_walk(struct list_buf *b, const char *path) {
	if (pathDepth(path) >= MAX_SYNC_DEPTH)
		return 0;
	DIR *dir = opendir(path);
	if (!dir)
		return 0;

	char path_buf[MAX_PATH];
	struct dirent *file;
	int err = 0;

	while ((!err) && ((file = readdir(dir)))) {
		if ((!file->d_name) || (file->d_name[0] == '.'))
			continue;

		int n = snprintf(path_buf, sizeof(path_buf), "%s/%s", path, file->d_name);
		if ((n < 0) || (n >= (int)sizeof(path_buf)))
			continue;

		struct stat st;
		if (lstat(path_buf, &st))
			continue;

		if ((st.st_mode & S_IFMT) == S_IFDIR) {
			st.st_size = 0;
			if (list_append(b, &st, path_buf + root_path_len + 1))
				err = -1;
			else
				err = list_walk(b, path_buf);
		} else
		if ((IS_SYNC_FILE(st.st_mode)) && (st.st_size <= MAX_FILESIZE)) {
			if (list_append(b, &st, path_buf + root_path_len + 1))
				err = -1;
		}
	}
	closedir(dir);
	return err;
}

char *list(khash_t(fd_to_name) *hash_table, int root_len, int *written_len) {
	struct list_buf b;
	b.cap = 1024 * 1024;
	b.len = 0;
	b.data = (char *)malloc(b.cap);
	*written_len = 0;
	if (!b.data)
		return NULL;

	b.len = snprintf(b.data, b.cap, "LIST\n");
	list_walk(&b, root_path);
	*written_len = b.len;
	return b.data;
}

int writeFile(unsigned char *buf, int size, char *path) {
	unlink(path);
	int fd = open(path, O_WRONLY | O_CREAT, 0644);
	if (fd < 0) {
		perror("open");
		return -1;
	}

	int written = 0;
	do {
		int written_bytes = write(fd, buf + written, size - written);
		if (written_bytes < 0) {
			perror("write");
			close(fd);
			return -1;
		}
		written += written_bytes;
	} while (written < size);

	close(fd);
	return 0;
}

int readFile(unsigned char *buf, int size, char *path) {
	int fd = open(path, O_RDONLY, 0644);
	if (fd < 0) {
		perror("open");
		return -1;
	}
#ifndef _WIN32
	flock(fd, LOCK_SH);
#endif

	int bytes_read = 0;
	do {
		int bytes = read(fd, buf + bytes_read, size - bytes_read);
		if (bytes <= 0) {
			perror("read");
#ifndef _WIN32
			flock(fd, LOCK_UN);
#endif
			close(fd);
			return bytes_read;
		}
		bytes_read += bytes;
	} while (bytes_read < size);

#ifndef _WIN32
	flock(fd, LOCK_UN);
#endif
	close(fd);
	return bytes_read;
}

int mkdirAuto(char *full_path, mode_t mode, int inotify_fd, khash_t(fd_to_name) *hash_table) {
	mode &= PEER_PERM_MASK;
#ifdef _WIN32
	int err = mkdir(full_path);
#else
	int err = mkdir(full_path, mode);
#endif
	if (err) {
		mkFullDir(inotify_fd, full_path, hash_table);
#ifdef _WIN32
		err = mkdir(full_path);
#else
		err = mkdir(full_path, mode);
#endif
	}

	if (!err) {
		markOwnChange('C', full_path);	// a directory a peer asked for: its IN_CREATE is not news
		watch(inotify_fd, full_path, hash_table, INOTIFY_FLAGS);
	}
	return err;
}

// Build root_path/rel for a path received from a peer, rejecting anything that could escape the sync root:
// - absolute paths, drive letters / streams (Windows)
// - any component starting with '.' (".." / "." and hidden files such as .carbonpaper.key, which the scanner never syncs anyway)
// - any intermediate component that is a symlink (a symlink inside the root must not redirect reads/writes/deletes outside of it)
// Returns 1 and fills out on success, 0 if the path is rejected.
static int makeSafePath(const char *rel, char *out, size_t outsz) {
	if ((!rel) || (!rel[0]) || (!root_path))
		return 0;

	if ((rel[0] == '/') || (rel[0] == '\\'))
		return 0;

#ifdef _WIN32
	if (strchr(rel, ':'))
		return 0;
#endif

	if (!syncNameOk(rel))
		return 0;

	const char *p = rel;
	int components = 0;
	while (*p) {
		if ((*p == '.') || (++ components > MAX_SYNC_DEPTH))
			return 0;
		while ((*p) && (*p != '/') && (*p != '\\'))
			p ++;
		while ((*p == '/') || (*p == '\\'))
			p ++;
	}

	int n = snprintf(out, outsz, "%s/%s", root_path, rel);
	if ((n < 0) || ((size_t)n >= outsz))
		return 0;

	// refuse to traverse symlinked directories
	const char *q = rel;
	while (*q) {
		const char *end = q;
		while ((*end) && (*end != '/') && (*end != '\\'))
			end ++;
		if (!*end)
			break; // last component: a symlink here is a regular synced object, never followed by lstat based code

		size_t cut = root_path_len + 1 + (size_t)(end - rel);
		char saved = out[cut];
		out[cut] = 0;
		struct stat st;
		int is_link = ((!lstat(out, &st)) && (IS_LNK(st.st_mode)));
		out[cut] = saved;
		if (is_link)
			return 0;

		q = end;
		while ((*q == '/') || (*q == '\\'))
			q ++;
	}
	return 1;
}

int writeFileAuto(unsigned char *data, int size, int inotify_fd, khash_t(fd_to_name) *hash_table, int replace) {
	char full_path[MAX_PATH];
	static unsigned int file_write_index = 0;

	char *line = (char *)data;
	unsigned char *file_data = (unsigned char *)strchr((char *)data, '\n');
	if (!file_data)
		return -1;
	file_data[0] = 0;
	file_data ++;

	char *mode_str = strchr(line, ':');
	if (!mode_str)
		return -1;

	mode_str[0] = 0;
	mode_str ++;

	unsigned int mode_u = 0;
	sscanf(mode_str, "%o", &mode_u);
	mode_t mode = peerMode(mode_u);

	char *path = strchr(mode_str, ':');
	if ((!path) || (!path[0]))
		return -1;

	path[0] = 0;
	path ++;

	time_t mtime = parseMtime(line);

	int file_size = size - (file_data - (unsigned char *)line);
	
	if (!makeSafePath(path, full_path, sizeof(full_path))) {
		DEBUG_PRINT("rejected unsafe path\n");
		return -1;
	}

	// "newest wins": never overwrite a local file that is newer than the incoming one,
	// whatever the message type (DATA/FILE) and whatever the mode is
	(void)replace;
	struct stat buf;
	if ((!lstat(full_path, &buf)) && (buf.st_mtime > mtime)) {
		DEBUG_PRINT("local file is newer %s (%lld > %lld)\n",  full_path, (long long)buf.st_mtime, (long long)mtime);
		return 0;
	}

	// The temporary file must live in the same directory as the destination: a bare relative name would be created
	// in the process working directory, and rename() fails (EXDEV) when that is another filesystem than the sync root.
	// It starts with '.', so neither the scanner nor the event handlers ever see it.
	char sync_file[MAX_PATH];
	char *slash = strrchr(full_path, '/');
#ifdef _WIN32
	char *bslash = strrchr(full_path, '\\');
	if (bslash > slash)
		slash = bslash;
#endif
	if (!slash)
		return -1;

	file_write_index ++;
	int sn = snprintf(sync_file, sizeof(sync_file), "%.*s/.sync.%08x.%.64s", (int)(slash - full_path), full_path, file_write_index, slash + 1);
	if ((sn < 0) || (sn >= (int)sizeof(sync_file))) {
		DEBUG_PRINT("path too long %s\n", full_path);
		return -1;
	}

	// the parent directory may not exist yet (file inside a directory we have not received)
	{
		char parent[MAX_PATH];
		struct stat pst;
		snprintf(parent, sizeof(parent), "%.*s", (int)(slash - full_path), full_path);
		if (stat(parent, &pst))
			mkFullDir(inotify_fd, full_path, hash_table);
	}

#ifndef _WIN32
	if ((mode & S_IFMT) == S_IFLNK) {
		deleteFileOrDirectoryNoEvent(inotify_fd, sync_file, hash_table);
		if (symlink((char *)file_data, sync_file)) {
			perror("symlink");
			return -1;
		}

		struct timeval times[2];
		times[0].tv_sec = mtime;
		times[0].tv_usec = 0;
		times[1].tv_sec = mtime;
		times[1].tv_usec = 0;
		lutimes(sync_file, times);

		if (renameFileOrDirectoryNoEvent(inotify_fd, sync_file, full_path, hash_table)) {
			unlink(sync_file);
			return -1;
		}

		add_skip_event(full_path);
		markOwnChange('M', full_path);
		return 0;
	} else
#endif
	{
		int fd = open(sync_file, O_WRONLY | O_CREAT | O_TRUNC, mode & PEER_PERM_MASK);
		if (fd < 0) {
			perror("open");
			return -1;
		}

#ifndef _WIN32
		flock(fd, LOCK_EX);
#endif

		int written = 0;
		while (written < file_size) {
			int written_bytes = write(fd, file_data + written, file_size - written);
			if (written_bytes < 0) {
				perror("write");
#ifndef _WIN32
				flock(fd, LOCK_UN);
#endif
				close(fd);
				unlink(sync_file);
				return -1;
			}
			written += written_bytes;
		}

#ifndef _WIN32
		flock(fd, LOCK_UN);
#endif
		close(fd);
	}

	struct timeval times[2];
	times[0].tv_sec = mtime;
	times[0].tv_usec = 0;
	times[1].tv_sec = mtime;
	times[1].tv_usec = 0;
	lutimes(sync_file, times);

	if (renameFileOrDirectoryNoEvent(inotify_fd, sync_file, full_path, hash_table)) {
		unlink(sync_file);
		return -1;
	}

	add_skip_event(full_path);
	markOwnChange('M', full_path);

	return 0;
}

unsigned char *readFileAuto(char *path, int *size, const char *method) {
	unsigned char *buffer = NULL;

	*size = -1;

	struct stat buf;
	if (lstat(path, &buf)) {
		perror("lstat");
		return NULL;
	}
#ifndef _WIN32
	if ((buf.st_mode & S_IFMT) == S_IFLNK) {
		*size = MAX_PATH + 4096;
		buffer = (unsigned char *)malloc(*size);
		if (buffer) {
			int bytes_read = snprintf((char *)buffer, 4096, "%s\n%lld.%lld:%o:%s\n", method, (long long)buf.st_mtime, (long long)buf.st_size, buf.st_mode, (char *)path + root_path_len + 1);
			if ((bytes_read < 0) || (bytes_read >= 4096)) {
				perror("snprintf");
				*size = -1;
				free(buffer);
				return NULL;
			}
			int link_buf = readlink(path, (char *)buffer + bytes_read, *size - bytes_read);
			if (link_buf < 0) {
				perror("readlink");
				*size = -1;
				free(buffer);
				return NULL;
			}
			*size = bytes_read + link_buf;
		} else
			perror("malloc");
		return buffer;
	}
#endif

	// The lstat() above and this open() are two steps: in between, a local user can swap the file for a symlink
	// (to /etc/shadow, say) or for a FIFO. O_NOFOLLOW refuses a symlink, O_NONBLOCK keeps open() from hanging on a
	// FIFO, and the fstat() below checks and describes the file that was really opened.
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK, 0644);
	if (fd < 0) {
		perror("open");
		return NULL;
	}
	struct stat fst;
	if ((fstat(fd, &fst)) || ((fst.st_mode & S_IFMT) != S_IFREG)) {
		DEBUG_PRINT("not a regular file (changed while being read): %s\n", path);
		close(fd);
		return NULL;
	}
	buf = fst;
#ifndef _WIN32
	flock(fd, LOCK_SH);
#endif

	*size = lseek(fd, 0, SEEK_END);
	lseek(fd, 0, SEEK_SET);

	if ((*size >= 0) && (*size <= MAX_FILESIZE)) {
		buffer = (unsigned char *)malloc(*size + 4096);
		if (buffer) {
			int bytes_read = snprintf((char *)buffer, 4096, "DATA\n%lld.%lld:%o:%s\n", (long long)buf.st_mtime, (long long)buf.st_size, buf.st_mode, (char *)path + root_path_len + 1);
			if ((bytes_read < 0) || (bytes_read >= 4096)) {
				free(buffer);
#ifndef _WIN32
				flock(fd, LOCK_UN);
#endif
				close(fd);
				return NULL;
			}	
			*size += bytes_read;
			while (bytes_read < *size) {
				int bytes = read(fd, buffer + bytes_read, *size - bytes_read);
				if (bytes <= 0) {
					free(buffer);
#ifndef _WIN32
					flock(fd, LOCK_UN);
#endif
					close(fd);
					return NULL;
				}
				bytes_read += bytes;
			}
		} else
			perror("malloc");
	}
#ifndef _WIN32
	flock(fd, LOCK_UN);
#endif
	close(fd);
	return buffer;
}

int genKey(const char *path) {
	unsigned char temp[32];

	if (randomBytes(temp, 32))
		return -1;

	unsigned char public_key[32];
	unsigned char private_key[64];

	crypto_eddsa_key_pair(private_key, public_key, temp);

	char full_path[MAX_PATH];

	snprintf(full_path, sizeof(full_path), "%s/.carbonpaper.key", path);
	if (writeFile(private_key, sizeof(private_key), full_path))
		return -1;

	char hex[65];
	keyHex(public_key, hex);
	fprintf(stderr, "generated key pair in [%s]\n", path);
	fprintf(stderr, "public key: %s\n", hex);
	fprintf(stderr, "(--peer-keys mode: give this public key to the other nodes, as --host address:port=%s)\n", hex);
	return 0;
}

int genLocalKey(unsigned char private_key[32], unsigned char public_key[32]) {
	unsigned char temp[32];

	if (randomBytes(temp, 32))
		return -1;

	crypto_blake2b(private_key, 32, temp, 32);
	crypto_x25519_public_key(public_key, private_key);

	fprintf(stderr, "generated local key pair\n");
	return 0;
}

int loadFile(const char *path, const char *filename, unsigned char *buf, int max_size) {
	char full_path[MAX_PATH];

	int n = snprintf(full_path, sizeof(full_path), "%s/%s", path, filename);
	if ((n < 0) || (n >= (int)sizeof(full_path)))
		return -1;

	return readFile(buf, max_size, full_path);
}

// TCP is a stream: recv() may return fewer bytes than requested. Read exactly len bytes (0 on success, -1 on error/close/timeout).
// Drop connections whose half-received message has made no progress for RX_STALL_TIMEOUT seconds.
static void rxWatchdog(struct doops_loop *loop) {
	int i;
	time_t now = time(NULL);
	for (i = 0; i < clients; i ++) {
		if ((hosts[i].sock) && (hosts[i].rx.hdr_len) && (now - hosts[i].rx.last_rx > RX_STALL_TIMEOUT)) {
			int stalled = hosts[i].sock;
			DEBUG_PRINT("receive stalled, dropping connection\n");
			loop_remove_io(loop, stalled);
			closeSocket(stalled);
		}
		if ((hosts[i].sock_accept) && (hosts[i].rx_a.hdr_len) && (now - hosts[i].rx_a.last_rx > RX_STALL_TIMEOUT)) {
			int stalled = hosts[i].sock_accept;
			DEBUG_PRINT("receive stalled, dropping connection\n");
			loop_remove_io(loop, stalled);
			closeSocket(stalled);
		}
	}
}

// One decrypted, authenticated message from a peer: DESC / LIST / PULL / UPDT / DATA / FILE / PING / SYNC.
// Everything a peer can make us parse lives here (text protocol, peer-controlled paths, modes, sizes, times).
// `pt` is NUL terminated at pt[size] and is modified in place.
static void handleMessage(struct doops_loop *loop, struct remote_client *host, int socket, unsigned char *pt, int size, unsigned char public_key[32], unsigned char private_key[64], unsigned char local_public_key[32], unsigned char local_private_key[32], int inotify_fd, khash_t(fd_to_name) *hash_table) {
	char full_path[MAX_PATH];
	int is_desc = 0;
	if (memcmp(pt, "DESC", 4) == 0)
		is_desc = 1;	

	if (memcmp(pt, "PING", 4) == 0) {
		sendData(loop, host, socket, (const unsigned char *)"PONG", 4, public_key, private_key, local_public_key, local_private_key, host->public_key, hash_table);
	} else
	if (memcmp(pt, "SYNC", 4) == 0) {
		int data_size = 0;
		char *data = list(hash_table, root_path_len, &data_size);
		if (data)
			sendData(loop, host, socket, (const unsigned char *)data, data_size, public_key, private_key, local_public_key, local_private_key, host->public_key, hash_table);
		free(data);
	} else
	if ((memcmp(pt, "PULL", 4) == 0) && (size >= 5)) {
		int fsize = -1;
		unsigned char *file_data = NULL;
		if (makeSafePath((char *)pt + 5, full_path, sizeof(full_path)))
			file_data = readFileAuto(full_path, &fsize, "DATA");
		else
			DEBUG_PRINT("rejected unsafe path\n");
		if ((file_data) && (fsize > 0)) {
			DEBUG_PRINT("pull request %s\n", pt + 5);
			if (sendData(loop, host, socket, file_data, fsize, public_key, private_key, local_public_key, local_private_key, host->public_key, hash_table) <= 0)
				DEBUG_PRINT("send error\n");
		}
		free(file_data);
	} else
	if ((memcmp(pt, "UPDT", 4) == 0) && (size >= 5)) {
		int fsize = -1;
		unsigned char *file_data = NULL;
		if (makeSafePath((char *)pt + 5, full_path, sizeof(full_path)))
			file_data = readFileAuto(full_path, &fsize, "FILE");
		else
			DEBUG_PRINT("rejected unsafe path\n");
		if ((file_data) && (fsize > 0)) {
			DEBUG_PRINT("full file sync %s\n", pt + 5);
			if (sendData(loop, host, socket, file_data, fsize, public_key, private_key, local_public_key, local_private_key, host->public_key, hash_table) <= 0)
				DEBUG_PRINT("send error\n");
		}
		free(file_data);
	} else
	if ((memcmp(pt, "DATA", 4) == 0) && (size >= 5)) {
		writeFileAuto(pt + 5, size - 5, inotify_fd, hash_table, 0);
	} else
	if ((memcmp(pt, "FILE", 4) == 0) && (size >= 5)) {
		writeFileAuto(pt + 5, size - 5, inotify_fd, hash_table, 1);
	} else
	if (((memcmp(pt, "LIST", 4) == 0) || (is_desc)) && (size >= 5)) {
		char *list = (char *)pt + 5;
		char *line = list;
		while (line) {
			list = strchr(list, '\n');
			if (list) {
				list[0] = 0;
				list ++;

				char *event_type = NULL;
				if (is_desc) {
					char *new_line = strchr(line, ':');
					if (new_line) {
						event_type = line;
						new_line[0] = 0;
						new_line ++;
						line = new_line;
					}
				}

				char *mode_str = strchr(line, ':');
				if (mode_str) {
					mode_str[0] = 0;
					mode_str ++;
					
					char *path = strchr(mode_str, ':');
					if ((path) && (path[0])) {
						path[0] = 0;
						path ++;

						if (!path[0]) {
							line = list;
							continue;
						}

						time_t mtime = parseMtime(line);
						unsigned int mode_u = 0;
						sscanf(mode_str, "%o", &mode_u);
						mode_t mode = peerMode(mode_u);

						char request_data[MAX_PATH + 5];
						if (!makeSafePath(path, full_path, sizeof(full_path))) {
							DEBUG_PRINT("rejected unsafe path\n");
							line = list;
							continue;
						}

						int sync = 0;
						struct stat buf;
						memset(&buf, 0, sizeof(buf));
						int lstat_error = lstat(full_path, &buf);

						long long file_size = 0;
						char *ref = strchr(line, '.');
						if ((ref) && (ref[0])) {
							// check size
							file_size = strtoll(ref + 1, NULL, 10);
							if (file_size < 0)
								file_size = 0;
						}


						if (lstat_error) {
							if (((mode & S_IFMT) != S_IFDIR) || (mkdirAuto(full_path, mode & PEER_PERM_MASK, inotify_fd, hash_table)))
								sync = 1;
						} else {
							if (buf.st_mtime < mtime) {
								sync = 1;
							} else
							if (buf.st_mtime > mtime) {
								sync = 2;
							} else
							if ((buf.st_size < file_size) && ((mode & S_IFMT) != S_IFDIR)) {
								sync = 1;
							}


							if ((sync == 1) && ((buf.st_mode & S_IFMT) == S_IFDIR) && ((mode & S_IFMT) == S_IFDIR)) {
								struct utimbuf times;
								times.actime = mtime;
								times.modtime = mtime;

								utime(full_path, &times);
								sync = 0;
							}
						}
						if (event_type) {
							if (strcmp(event_type, "deleted") == 0) {
								// the event carries the time of the deletion: keep anything modified after it
								// (a directory is not judged by its own mtime: that changes whenever an entry is added or removed -
								// including the removal of its children a moment ago - and says nothing about newer content.
								// removeTreeNoEvent() keeps every file modified after the delete, and rmdir() then fails, so a
								// directory that still holds something newer is kept, an emptied one is removed.)
								if ((!lstat_error) && (mtime) && ((buf.st_mode & S_IFMT) != S_IFDIR) && (buf.st_mtime > mtime))
									DEBUG_PRINT("local %s is newer than the remote delete, keeping it\n", full_path);
								else
									removeTreeNoEvent(full_path, mtime);
								sync = 0;
							} else
							if (strcmp(event_type, "attr") == 0) {
								if (!lstat_error) {
									if (is_desc) {
										// (chmod() follows symlinks: never applied to a symlink. And only when the permissions really
										// differ: a chmod that changes nothing still changes the ctime, which would show up as a
										// "local" attribute change and be announced to every peer.)
										if (buf.st_mtime != mtime) {
											struct timeval times[2];
											times[0].tv_sec = mtime;
											times[0].tv_usec = 0;
											times[1].tv_sec = mtime;
											times[1].tv_usec = 0;

											DEBUG_PRINT("change mtime %s %lld => %lld\n", full_path, (long long)buf.st_mtime, (long long)mtime);
											if (!lutimes(full_path, times)) {
												add_skip_event(full_path);
												markOwnChange('A', full_path);
											}
										}
										if (((mode & PEER_PERM_MASK) != (buf.st_mode & PEER_PERM_MASK)) && (!IS_LNK(buf.st_mode))) {
											DEBUG_PRINT("change mode %s %o => %o\n", full_path, buf.st_mode, mode);
											if (!chmod(full_path, chmodTarget(mode, buf.st_mode))) {
												add_skip_event(full_path);
												markOwnChange('A', full_path);
											}
										}
										sync = 0;
									} else
									if ((buf.st_mtime == mtime) && (sync)) {
										if (((mode & PEER_PERM_MASK) != (buf.st_mode & PEER_PERM_MASK)) && (buf.st_size == file_size) && (!IS_LNK(buf.st_mode)) && (!chmod(full_path, chmodTarget(mode, buf.st_mode)))) {
											add_skip_event(full_path);
											markOwnChange('A', full_path);
											sync = 0;
										}
									}
								}
							} else
							if (strcmp(event_type, "write") == 0) {
								// ask for the full file only if ours is not newer than the remote one
								if ((lstat_error) || (buf.st_mtime <= mtime))
									sync = 4;
							}
						}

						switch (sync) {
							case 1:
							case 4:
								if (sync == 4) {
									DEBUG_PRINT("update %s\n", path);
									snprintf(request_data, sizeof(request_data), "UPDT\n%s", path);
								} else {
									DEBUG_PRINT("pull %s\n", path);
									snprintf(request_data, sizeof(request_data), "PULL\n%s", path);
								}
								if (sendData(loop, host, socket, (const unsigned char *)request_data, strlen(request_data), public_key, private_key, local_public_key, local_private_key, host->public_key, hash_table) <= 0) {
									DEBUG_PRINT("send error\n");
									list = NULL;
								}
								break;
						}
					}
				}
			}
			line = list;
		}
	}
}

int receiveData(struct doops_loop *loop, int socket, unsigned char public_key[32], unsigned char private_key[64], unsigned char local_public_key[32], unsigned char local_private_key[32], int inotify_fd, khash_t(fd_to_name) *hash_table) {
	unsigned char *buffer = NULL;
	unsigned int msg_size = 0;

	struct remote_client *host = findHost(socket);
	if (!host) {
		DEBUG_PRINT("cannot identify host\n");
		loop_remove_io(loop, socket);
		closeSocket(socket);
		return -1;
	}
	struct rx_state *rx = (socket == host->sock) ? &host->rx : &host->rx_a;

	// Incremental, non-blocking receive: take whatever is available, remember how far the current message got and
	// return. A peer that stalls or lies about a length can neither block the loop nor make us allocate more than
	// the bytes it really sends. (epoll/poll/select are level-triggered: leftover data wakes us again.)
	int complete = 0;
	int budget = 32;
#ifdef _WIN32
	budget = 1;	// no MSG_DONTWAIT here: exactly one recv per readiness event
#endif
	while ((budget --) > 0) {
		ssize_t recv_size;
		if (rx->hdr_len < sizeof(rx->hdr)) {
			recv_size = recv(socket, (char *)rx->hdr + rx->hdr_len, sizeof(rx->hdr) - rx->hdr_len, MSG_NOSIGNAL | MSG_DONTWAIT);
		} else {
			if (rx->got == rx->cap) {
				unsigned int new_cap = rx->cap ? rx->cap * 2 : RX_INITIAL_CAP;
				if (new_cap > rx->size)
					new_cap = rx->size;
				unsigned char *grown = (unsigned char *)realloc(rx->buf, new_cap);
				if (!grown) {
					perror("malloc");
					loop_remove_io(loop, socket);
					closeSocket(socket);
					return -1;
				}
				rx->buf = grown;
				rx->cap = new_cap;
			}
			recv_size = recv(socket, (char *)rx->buf + rx->got, rx->cap - rx->got, MSG_NOSIGNAL | MSG_DONTWAIT);
		}
		int recv_errno = errno;

		if (recv_size <= 0) {
#ifndef _WIN32
			// only a failed read (recv_size < 0) can mean "nothing yet" / "not connected yet"; 0 is an orderly close
			if (recv_size < 0) {
				if ((recv_errno == EWOULDBLOCK) || (recv_errno == EAGAIN) || (recv_errno == EINTR))
					break;
				if ((recv_errno == EINPROGRESS) || ((recv_errno == ENOTCONN) && (socket == host->sock) && (host->connect_request))) {
					host->timestamp = time(NULL);
					return 0;
				}
			}
#endif
			DEBUG_PRINT("connection closed or recv error\n");
			loop_remove_io(loop, socket);
			closeSocket(socket);
			return -1;
		}
		rx->last_rx = time(NULL);

#ifndef _WIN32
		// data arrived on the outgoing socket: the connection is really established now
		if ((socket == host->sock) && (host->connect_request)) {
			int arg = fcntl(socket, F_GETFL, NULL);
			if (arg > 0)
				fcntl(socket, F_SETFL, arg & (~O_NONBLOCK));

			host->connect_request = 0;
			DEBUG_INFO("connected to %s:%i\n", host->hostname, host->port);
		}
#endif

		if (rx->hdr_len < sizeof(rx->hdr)) {
			rx->hdr_len += (unsigned int)recv_size;
			if (rx->hdr_len < sizeof(rx->hdr))
				continue;

			memcpy(&msg_size, rx->hdr, sizeof(msg_size));
			msg_size = ntohl(msg_size);
			// before the handshake the only acceptable frame is a HELLO; afterwards a message is at least
			// counter + 1 byte + signature, and a HELLO is never acceptable again
			unsigned int max_size = rx->authed ? MAX_MESSAGE : PREAUTH_MAX_MESSAGE;
			int established = (socket == host->sock) ? host->have_key : host->have_key_a;
			if ((msg_size == 0) || (msg_size >= max_size) || ((!established) && (msg_size != helloSize())) || ((established) && (msg_size < NONCE_SIZE + 64 + 1))) {
				DEBUG_PRINT("message size %u rejected (%s)\n", msg_size, rx->authed ? "authenticated" : "not yet authenticated");
				if ((!established) && (msg_size == (peer_keys ? HELLO_SIZE : HELLO_SIZE_PEER)))
					DEBUG_PRINT("%s looks like a HELLO of the %s: both nodes must use the same key mode\n", host->hostname, peer_keys ? "shared-key mode (this node runs --peer-keys)" : "--peer-keys mode (this node uses the shared key)");
				loop_remove_io(loop, socket);
				closeSocket(socket);
				return -1;
			}
			rx->size = msg_size;
			rx->got = 0;
			continue;
		}

		rx->got += (unsigned int)recv_size;
		if (rx->got < rx->size)
			continue;
		complete = 1;
		break;
	}

	if (!complete)
		return 0;

	// one whole message: take it out of the connection state
	buffer = rx->buf;
	msg_size = rx->size;
	rx->buf = NULL;
	rx->cap = rx->got = rx->size = 0;
	rx->hdr_len = 0;

	struct session *ses = (socket == host->sock) ? &host->ses : &host->ses_a;
	const unsigned char *verify_key = peer_keys ? host->peer_key : public_key;
	if (!ses->established) {
		// the key this connection must be signed with: the shared key, or the one pinned for this host
		int hr = (msg_size != helloSize()) ? -1 : sessionAccept(ses, buffer, verify_key);
		if ((hr == -2) && (msg_size == HELLO_SIZE_PEER)) {
			char got[65], want[65];
			keyHex(buffer + 69, got);
			keyHex(verify_key, want);
			DEBUG_PRINT("%s presented key %.16s... but is configured with %.16s...: refused\n", host->hostname, got, want);
		}
		free(buffer);
		int bad = (hr != 0);
		if (bad) {
			DEBUG_PRINT("handshake failed (bad or unsigned HELLO)\n");
			loop_remove_io(loop, socket);
			closeSocket(socket);
			return -1;
		}
		if (socket == host->sock)
			host->have_key = 1;
		else
			host->have_key_a = 1;
		DEBUG_PRINT("session established\n");
		return sendData(loop, host, socket, (const unsigned char *)"SYNC", 4, public_key, private_key, local_public_key, local_private_key, host->public_key, hash_table);
	}

	// authenticate BEFORE allocating the plaintext
	if (verifyMessage(ses, buffer, (int)msg_size, verify_key)) {
		free(buffer);
		DEBUG_PRINT("message rejected (bad signature, replayed, reordered or reflected)\n");
		loop_remove_io(loop, socket);
		closeSocket(socket);
		return -1;
	}
	rx->authed = 1;
	unsigned int len_received = msg_size;

	unsigned char *pt = (unsigned char *)malloc(msg_size + 1);
	if (!pt) {
		perror("malloc");
		free(buffer);
		loop_remove_io(loop, socket);
		closeSocket(socket);
		return -1;
	}
	memset(pt, 0, msg_size + 1);
	int size = decryptMessage(ses, buffer, pt, len_received);
	if (size <= 0) {
		free(pt);
		free(buffer);
		DEBUG_PRINT("signature verify failed\n");
		loop_remove_io(loop, socket);
		closeSocket(socket);
		return -1;
	} else {
		pt[size] = 0;
		if (size >= 4)
	{
			current_origin = (int)(host - hosts);
			handleMessage(loop, host, socket, pt, size, public_key, private_key, local_public_key, local_private_key, inotify_fd, hash_table);
			current_origin = -1;
		}
	}
	
	free(pt);
	free(buffer);

	host->timestamp = time(NULL);

	return 0;
}

// Queue our signed HELLO on a fresh connection (role 0 = we connected, 1 = we accepted).
static int sendHello(struct doops_loop *loop, struct remote_client *host, int socket, int role, unsigned char private_key[64]) {
	struct session *ses = (socket == host->sock) ? &host->ses : &host->ses_a;
	unsigned char frame[sizeof(unsigned int) + HELLO_SIZE_MAX];
	unsigned int size = htonl(helloSize());

	memcpy(frame, &size, sizeof(size));
	if (sessionStart(ses, role, frame + sizeof(size), private_key))
		return -1;
	return (addToBuffer(loop, host, socket, frame, sizeof(size) + helloSize()) < 0) ? -1 : 0;
}

void *validHost(struct doops_loop *loop, struct sockaddr_in *client_addr, int sock, unsigned char private_key[64]) {
	int i;
	for (i = 0; i < clients; i ++) {
		if (hosts[i].servaddr.sin_addr.s_addr == client_addr->sin_addr.s_addr) {
			if (hosts[i].sock_accept) {
				// The address is all that the new connection has proven so far: it must not push out a connection
				// that is authenticated and alive. (A dead one goes quiet and is replaced after REPLACE_IDLE seconds.)
				if ((hosts[i].rx_a.authed) && (time(NULL) - hosts[i].rx_a.last_rx < REPLACE_IDLE)) {
					DEBUG_PRINT("connection from %s refused: an authenticated connection is active\n", hosts[i].hostname);
					return NULL;
				}
				loop_remove_io(loop, hosts[i].sock_accept);
				closeSocket(hosts[i].sock_accept);
				free(hosts[i].write_buffer_a);
				hosts[i].write_buffer_a = NULL;
				hosts[i].write_buffer_len_a = 0;
				hosts[i].have_key_a = 0;
			}
			hosts[i].sock_accept = sock;
			if (sendHello(loop, &hosts[i], sock, 1, private_key)) {
				free(hosts[i].write_buffer_a);
				hosts[i].write_buffer_a = NULL;
				hosts[i].write_buffer_len_a = 0;
				hosts[i].sock_accept = 0;
				return NULL;
			}

			hosts[i].timestamp = time(NULL);

			return &hosts[i];
		}
	}

	return NULL;
}

int client_connect(struct doops_loop *loop, struct remote_client *host, unsigned char private_key[64]) {
	if (!host)
		return -1;

	if (host->sock) {
		loop_remove_io(loop, host->sock);
		closeSocket(host->sock);
		free(host->write_buffer);
		host->write_buffer = NULL;
		host->write_buffer_len = 0;
	}

	host->sock = socket(AF_INET, SOCK_STREAM, 0);
	host->have_key = 0;

#ifndef _WIN32
	struct timeval tv;
	tv.tv_sec = 1;
	tv.tv_usec = 0;
#else
	DWORD tv = 1000;
#endif
	setsockopt(host->sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
	setsockopt(host->sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv));

	host->servaddr.sin_family = AF_INET;
	host->servaddr.sin_addr.s_addr = inet_addr(host->hostname);
	host->servaddr.sin_port = htons(host->port);

	host->connect_request = 0;
#ifndef _WIN32
	int arg = fcntl(host->sock, F_GETFL, NULL);
	if (arg > 0)
		fcntl(host->sock, F_SETFL, arg | O_NONBLOCK);
#endif
	if (connect(host->sock, (struct sockaddr *)&host->servaddr, sizeof(host->servaddr))) {
#ifndef _WIN32
		if ((errno == EWOULDBLOCK) || (errno == EINPROGRESS))
			host->connect_request = time(NULL);

		if (!host->connect_request)
#endif
		{
			perror("connect");
			DEBUG_PRINT("error connecting to %s:%i\n", host->hostname, host->port);
			closeSocket(host->sock);
			host->sock = 0;
			return -1;
		}
	}

	if (sendHello(loop, host, host->sock, 0, private_key)) {
		closeSocket(host->sock);
		host->sock = 0;
		return -1;
	}

#ifndef _WIN32
	DEBUG_INFO("connect request to %s:%i\n", host->hostname, host->port);
#else
	DEBUG_INFO("connected to %s:%i\n", host->hostname, host->port);
#endif

	loop_add_io_data(loop, host->sock, DOOPS_READWRITE, host);

	host->timestamp = time(NULL);
	return 0;
}

#ifndef _WIN32
// SIGINT / SIGTERM stop the event loop; main() then releases connections, buffers and key material in order.
static struct doops_loop *terminate_loop;
static void onTerminate(int sig) {
	(void)sig;
	loop_quit(terminate_loop);
}
#endif

int main(int argc, char **argv) {
	static khash_t(fd_to_name) *hash_table;
	khint_t k;
	struct doops_loop loop;
	int fd;
	int wd;
	int port = 4804;
	const char *key_path = ".";
	static unsigned char private_key[64];
	static unsigned char public_key[32];
	static unsigned char local_private_key[32];
	static unsigned char local_public_key[32];

#ifdef _WIN32
	WORD wVersionRequested = MAKEWORD(2, 2);
	WSADATA wsaData;

	WSAStartup(wVersionRequested, &wsaData);
#endif

	fprintf(stderr, "carbonpaper v0.1 - real-time bidirectional directory synchronization tool\n(c)2023 - 2026 by Eduard Suica (BSD-simplified license)\n\n");

	int path_index = 1;
	int show_pubkey = 0;
	int i;
	for (i = 1; i < argc; i ++) {
		if (strcmp(argv[i], "--genkey") == 0) {
			if (i + 1 < argc) {
				i ++;
				key_path = argv[i];
				if (genKey(key_path)) {
					fprintf(stderr, "error generating key\n");
					exit(1);
				}
				path_index = i + 1;
				if (path_index == argc)
					exit(0);
			} else {
				fprintf(stderr, "--genkey: key path missing\n");
				exit(1);
			}
		} else
		if (strcmp(argv[i], "--keypath") == 0) {
			if (i + 1 < argc) {
				i ++;
				key_path = argv[i];
				path_index = i + 1;
			} else {
				fprintf(stderr, "--keypath: key path missing\n");
				exit(1);
			}
		} else
		if (strcmp(argv[i], "--port") == 0) {
			if (i + 1 < argc) {
				i ++;
				port = atoi(argv[i]);
				path_index = i + 1;
			} else {
				fprintf(stderr, "--port: port number missing\n");
				exit(1);
			}
		} else
		if (strcmp(argv[i], "--host") == 0) {
			if (i + 1 < argc) {
				i ++;
				hosts = (struct remote_client *)realloc(hosts, sizeof(struct remote_client) * (clients + 1));
				if (!hosts) {
					perror("realloc");
					exit(1);
				}
				memset(&hosts[clients], 0, sizeof(struct remote_client));
				snprintf(hosts[clients].hostname, 0x100, "%s", argv[i]);
				// address[:port][=public key]  (the key pins the node's identity, see --peer-keys)
				char *key_ref = strchr(hosts[clients].hostname, '=');
				if (key_ref) {
					key_ref[0] = 0;
					key_ref ++;
					if (parseKeyHex(key_ref, hosts[clients].peer_key)) {
						fprintf(stderr, "--host %s: the key after '=' must be 64 hexadecimal characters\n", hosts[clients].hostname);
						exit(1);
					}
					hosts[clients].has_peer_key = 1;
				}
				char *port_ref = strchr(hosts[clients].hostname, ':');
				if (port_ref) {
					port_ref[0] = 0;
					port_ref ++;
					hosts[clients].port = atoi(port_ref);
				}
				if (!hosts[clients].port)
					hosts[clients].port = 4804;

				fprintf(stderr, "added host %s:%i\n", hosts[clients].hostname, hosts[clients].port);
				clients ++;
				path_index = i + 1;
			} else {
				fprintf(stderr, "--host: host missing\n");
				exit(1);
			}
		} else
		if (strcmp(argv[i], "--enable-delete") == 0) {
			enable_file_delete = 1;
			path_index = i + 1;
		} else
		if (strcmp(argv[i], "--no-relay") == 0) {
			no_relay = 1;
			path_index = i + 1;
		} else
		if (strcmp(argv[i], "--peer-keys") == 0) {
			peer_keys = 1;
			path_index = i + 1;
		} else
		if (strcmp(argv[i], "--show-pubkey") == 0) {
			show_pubkey = 1;
			path_index = i + 1;
		}
	}

	if (show_pubkey) {
		// print this node's public key (what the other nodes need for --peer-keys) and exit
		unsigned char sk[64];
		if (loadFile(key_path, ".carbonpaper.key", sk, sizeof(sk)) != sizeof(sk)) {
			fprintf(stderr, "Error loading keys from [%s]\n\nTry using --genkey first.\n\n", key_path);
			exit(1);
		}
		char hex[65];
		keyHex(sk + 32, hex);
		printf("%s\n", hex);
		exit(0);
	}

	if (path_index != argc - 1) {
		fprintf(stderr, "Usage: %s [options] path_to_sync\n\nAvailable options:\n\t--genkey path\t\tgenerate a new key pair in path (the shared network key, or with --peer-keys this node's own key)\n\t--keypath path\t\tuse the key in given path (default is current path)\n\t--show-pubkey\t\tprint the public key of the key in --keypath and exit\n\t--peer-keys\t\tone key pair per node instead of one shared key: every --host must be pinned to that node's\n\t\t\t\tpublic key, as --host address[:port]=<64 hex characters> [shared key by default]\n\t--port    \t\tlisten on TCP port (default 4804)\n\t--host hostaddr[:port]\tconnect to client at hostaddr(ip)\n\t--enable-delete\t\tenable file delete propagation [disabled by default]\n\t--no-relay\t\tdo not forward changes received from a peer (only for a full mesh: every node is\n\t\t\t\tconnected to every other node) [disabled by default]\n\n", argv[0]);
		exit(1);
	}

	if (loadFile(key_path, ".carbonpaper.key", private_key, sizeof(private_key)) != sizeof(private_key)) {
		fprintf(stderr, "Error loading keys from [%s]\n\nTry using --genkey first.\n\n", key_path);
		exit(1);
	}

	memcpy(public_key, private_key + sizeof(public_key), sizeof(public_key));

	// the key mode must be consistent with how the hosts were given
	{
		int h;
		for (h = 0; h < clients; h ++) {
			if ((peer_keys) && (!hosts[h].has_peer_key)) {
				fprintf(stderr, "--peer-keys: host %s has no key. Use --host address[:port]=<64 hex characters> (the host's public key, see --show-pubkey)\n", hosts[h].hostname);
				exit(1);
			}
			if ((!peer_keys) && (hosts[h].has_peer_key)) {
				fprintf(stderr, "--host %s: a public key is only used with --peer-keys; add --peer-keys, or remove the key\n", hosts[h].hostname);
				exit(1);
			}
			if ((peer_keys) && (!memcmp(hosts[h].peer_key, public_key, 32))) {
				fprintf(stderr, "--host %s is configured with this node's own public key\n", hosts[h].hostname);
				exit(1);
			}
		}
		if (peer_keys) {
			char hex[65];
			keyHex(public_key, hex);
			fprintf(stderr, "key mode: one key per node (--peer-keys). This node's public key: %s\n", hex);
			for (h = 0; h < clients; h ++) {
				keyHex(hosts[h].peer_key, hex);
				fprintf(stderr, "  %s:%i is pinned to key %.16s...\n", hosts[h].hostname, hosts[h].port, hex);
			}
			if (!clients)
				fprintf(stderr, "warning: no --host given: with --peer-keys only configured hosts are accepted, so nobody can connect\n");
		} else {
			fprintf(stderr, "key mode: one shared key for all nodes\n");
		}
	}

	if (genLocalKey(local_private_key, local_public_key)) {
		fprintf(stderr, "Error generating local key pair.\n\n");
		exit(1);
	}

#ifndef NO_INOTIFY
	fd = inotify_init();

	if (fd < 0) {
		perror("inotify_init");
		exit(1);
	}

	wd = inotify_add_watch(fd, argv[path_index], INOTIFY_FLAGS);
	if (wd < 0) {
		perror("inotify_add_watch");
		exit(1);
	}
#else
	fd = 0;
#endif

	static int server_socket;
	static int inotify_fd;

	inotify_fd = fd;
	server_socket = socket(AF_INET, SOCK_STREAM, 0);

	if (server_socket == -1) {
		perror("socket");
		exit(1);
	}

	struct sockaddr_in servaddr;
	memset(&servaddr, 0, sizeof(servaddr));

	servaddr.sin_family = AF_INET;
	servaddr.sin_addr.s_addr = htonl(INADDR_ANY);
	servaddr.sin_port = htons(port);

	int val = 1;
	setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, (const char *)&val, sizeof(int));

	if ((bind(server_socket, (struct sockaddr *)&servaddr, sizeof(servaddr))) != 0) {
		perror("bind");
		exit(0);
	}

	if (listen(server_socket, 1024)) {
		perror("listen");
		exit(0);
	}

	hash_table = kh_init(fd_to_name);
	ignore_io = kh_init(inotify_ignore);
	path_map = kh_init(path_to_wd);

	// makeSafePath()/list() need the root: set it before anything else can use it
	root_path = argv[path_index];
	root_path_len = strlen(argv[path_index]);
	// strip trailing separators: all relative-path code assumes root_path has none ("/srv/sync/" -> "/srv/sync")
	while ((root_path_len > 1) && ((root_path[root_path_len - 1] == '/')
#ifdef _WIN32
		|| (root_path[root_path_len - 1] == '\\')
#endif
	))
		root_path[-- root_path_len] = 0;

	scan_directory(fd, argv[path_index], hash_table);

#ifndef _WIN32
	tableSet(hash_table, wd, argv[path_index]);

	signal(SIGPIPE, SIG_IGN);
#endif

	loop_init(&loop);
#ifndef _WIN32
	terminate_loop = &loop;
	{
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = onTerminate;
		sigemptyset(&sa.sa_mask);		// no SA_RESTART: the wait for events must return
		sigaction(SIGINT, &sa, NULL);
		sigaction(SIGTERM, &sa, NULL);
	}
#endif

#ifndef NO_INOTIFY
	loop_add_io(&loop, fd, DOOPS_READ);
#endif
	loop_add_io(&loop, server_socket, DOOPS_READ);

	// forget stale entries of the "files we wrote ourselves" table
	loop_schedule(&loop, {
		pruneSkipEvents();
		pruneOwnChanges();
	}, 30000);

	// drop connections whose half-received message has made no progress for RX_STALL_TIMEOUT seconds
	loop_schedule(&loop, {
		rxWatchdog(loop);
	}, 2000);

	if (hosts) {
		loop_schedule(&loop, {
			int i;
			for (i = 0; i < clients; i ++) {
				if ((!hosts[i].sock) || (time(NULL) - hosts[i].timestamp >= 480) || ((hosts[i].connect_request) && (time(NULL) - hosts[i].connect_request >= 48))) {
					client_connect(loop, &hosts[i], private_key);
				} else {
					if ((hosts[i].sock) && (!hosts[i].connect_request))
						sendData(loop, &hosts[i], hosts[i].sock, (const unsigned char *)"PING", 4, public_key, private_key, local_public_key, local_private_key, hosts[i].public_key, hash_table);
					if (hosts[i].sock_accept)
						sendData(loop, &hosts[i], hosts[i].sock_accept, (const unsigned char *)"PING", 4, public_key, private_key, local_public_key, local_private_key, hosts[i].public_key, hash_table);
				}
			}
		}, -4800);
	}

#ifdef _WIN32
	HANDLE filechanged = CreateFileA(argv[path_index], FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
	OVERLAPPED overlapped;
	memset(&overlapped, 0, sizeof(overlapped));
	overlapped.hEvent = CreateEvent(NULL, FALSE, 0, NULL);
	uint8_t change_buf[64 * 1024];

	if (ReadDirectoryChangesW(filechanged, change_buf, sizeof(change_buf), TRUE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE, NULL, &overlapped, NULL)) {
		loop_schedule(&loop, {
			if (WaitForSingleObject(overlapped.hEvent, 10) == WAIT_OBJECT_0) {
				consume(loop, argv[path_index], filechanged, &overlapped, change_buf, public_key, private_key, local_public_key, local_private_key, hash_table);
				// documented pattern: clear the OVERLAPPED (keeping hEvent) before re-issuing the request
				overlapped.Internal = overlapped.InternalHigh = 0;
				overlapped.Offset = overlapped.OffsetHigh = 0;
				ReadDirectoryChangesW(filechanged, change_buf, sizeof(change_buf), TRUE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE, NULL, &overlapped, NULL);
			}
		}, 480);
	} else {
		DEBUG_INFO("error initializing file watcher - local files will not be uploaded\n");
	}
#endif
	loop_on_write(&loop, {
		int sock = loop_event_socket(loop);
		struct remote_client *host = (struct remote_client *)loop_event_data(loop);
		if (!host) {
			loop_pause_write_io(loop, sock);
			return;
		} else
		// only the OUTGOING socket can be "connecting": a writable accepted socket must not touch that state
		if ((sock == host->sock) && (host->connect_request)) {
#ifndef _WIN32
			int soerr = 0;
			socklen_t soerr_len = sizeof(soerr);
			if ((!getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&soerr, &soerr_len)) && (soerr)) {
				DEBUG_PRINT("connect to %s:%i failed: %s\n", host->hostname, host->port, strerror(soerr));
				loop_remove_io(loop, sock);
				closeSocket(sock);
				return;
			}

			int arg = fcntl(sock, F_GETFL, NULL);
			if (arg > 0)
				fcntl(sock, F_SETFL, arg & (~O_NONBLOCK));

			host->connect_request = 0;
			DEBUG_INFO("connected to %s:%i\n", host->hostname, host->port);
			return;
#endif
		}

		if (sock == host->sock) {
			if (!host->write_buffer_len) {
				loop_pause_write_io(loop, sock);
				return;
			}
			int sent = send(sock, (const char *)host->write_buffer, host->write_buffer_len, MSG_NOSIGNAL);
			if (sent < 0) {
				perror("send");
				free(host->write_buffer);
				host->write_buffer = NULL;
				host->write_buffer_len = 0;

				loop_remove_io(loop, sock);
				closeSocket(sock);
				return;
			}
			if (sent > 0) {
				host->timestamp = time(NULL);
				if (sent == host->write_buffer_len) {
					free(host->write_buffer);
					host->write_buffer = NULL;
					host->write_buffer_len = 0;
				} else {
					memmove(host->write_buffer, host->write_buffer + sent, host->write_buffer_len - sent);
					host->write_buffer_len -= sent;
					host->write_buffer = (unsigned char *)realloc(host->write_buffer, host->write_buffer_len);
				}
			}
		} else {
			if (!host->write_buffer_len_a) {
				loop_pause_write_io(loop, sock);
				return;
			}
			int sent = send(sock, (const char *)host->write_buffer_a, host->write_buffer_len_a, MSG_NOSIGNAL);
			if (sent < 0) {
				perror("send");
				free(host->write_buffer_a);
				host->write_buffer_a = NULL;
				host->write_buffer_len_a = 0;

				loop_remove_io(loop, sock);
				closeSocket(sock);
				return;
			}
			if (sent > 0) {
				host->timestamp = time(NULL);
				if (sent == host->write_buffer_len_a) {
					free(host->write_buffer_a);
					host->write_buffer_a = NULL;
					host->write_buffer_len_a = 0;
				} else {
					memmove(host->write_buffer_a, host->write_buffer_a + sent, host->write_buffer_len_a - sent);
					host->write_buffer_len_a -= sent;
					host->write_buffer_a = (unsigned char *)realloc(host->write_buffer_a, host->write_buffer_len_a);
				}
			}
		}
	});

	loop_on_read(&loop, {
#ifndef NO_INOTIFY
		char buffer[EVENT_BUF_LEN];
#endif
		int fd = loop_event_socket(loop);
		if (fd == server_socket) {
			struct sockaddr_in client_addr;
			socklen_t len = sizeof(client_addr);
			int sock = accept(server_socket, (struct sockaddr *)&client_addr, &len);
			if (sock < 0) {
				perror("accept");
			} else {
				void *host_data = validHost(loop, &client_addr, sock, private_key);
				if (host_data) {
					DEBUG_INFO("accepted connection request\n");
#ifndef _WIN32
					struct timeval tv;
					tv.tv_sec = 1;
					tv.tv_usec = 0;
#else
					DWORD tv = 1000;
#endif
					setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
					setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv));
					loop_add_io_data(loop, sock, DOOPS_READWRITE, host_data);
				} else {
					DEBUG_PRINT("connection request rejected (unknown address, or an authenticated connection is already active)\n");
#ifndef _WIN32
					close(sock);
#else					
					closesocket(sock);
#endif
				}
			}
		} else
#ifndef NO_INOTIFY
		if (fd == inotify_fd) {
			int length = read(fd, buffer, EVENT_BUF_LEN);
			consume(loop, fd, buffer, length, public_key, private_key, local_public_key, local_private_key, hash_table);
		} else
#endif
		{
			receiveData(loop, fd, public_key, private_key, local_public_key, local_private_key, inotify_fd, hash_table);
		}
	});
	loop_run(&loop);
	loop_deinit(&loop);

#ifndef NO_INOTIFY
	inotify_rm_watch(fd, wd);
#endif

	for (k = 0; k < kh_end(hash_table); ++k) {
		if (kh_exist(hash_table, k))
			free((char*)kh_value(hash_table, k));
	}

	for (k = 0; k < kh_end(path_map); ++k) {
		if (kh_exist(path_map, k))
			free((char*)kh_key(path_map, k));
	}

	// connections, their buffers and sessions, then the listening socket and the key material
	for (i = 0; i < clients; i ++) {
		closeSocket(hosts[i].sock);
		closeSocket(hosts[i].sock_accept);
	}
	free(hosts);
	hosts = NULL;
	clients = 0;
#ifdef _WIN32
	closesocket(server_socket);
#else
	close(server_socket);
#endif
	crypto_wipe(private_key, sizeof(private_key));
	crypto_wipe(local_private_key, sizeof(local_private_key));

	if (own_changes_table) {
		khint_t k;
		for (k = kh_begin(own_changes_table); k != kh_end(own_changes_table); ++ k)
			if (kh_exist(own_changes_table, k))
				free((char *)kh_key(own_changes_table, k));
		kh_destroy(own_changes, own_changes_table);
		own_changes_table = NULL;
	}
	kh_destroy(inotify_ignore, ignore_io);
	kh_destroy(path_to_wd, path_map);
	kh_destroy(fd_to_name, hash_table);

	hash_table = NULL;
	path_map = NULL;

#ifdef _WIN32
	CloseHandle(overlapped.hEvent);
	CloseHandle(filechanged);
	WSACleanup();
#else
	close(fd);
#endif
	return 0;
}
