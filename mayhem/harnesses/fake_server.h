// Fake X Protocol server for the mysql-connector-cpp fuzz harnesses.
//
// The harness listens once on a unix socket under $TMPDIR. Per input, one connection is
// served: a writer thread sends the canned prefix + the fuzz bytes as the "server stream",
// then shutdown(SHUT_WR) so the client sees EOF instead of waiting; a reader thread drains
// whatever the client sends until it closes. Nothing is kept across inputs except the
// listening socket (read-only state).
#pragma once
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace fz {

// X Protocol server message types (cdk/protocol/mysqlx/pb/mysqlx.proto).
static inline std::string frame(unsigned char type, const std::string &payload = "") {
  uint32_t len = (uint32_t)payload.size() + 1;
  std::string f;
  f.push_back((char)(len & 0xff));
  f.push_back((char)((len >> 8) & 0xff));
  f.push_back((char)((len >> 16) & 0xff));
  f.push_back((char)((len >> 24) & 0xff));
  f.push_back((char)type);
  f += payload;
  return f;
}
static const unsigned char kOk = 0, kAuthOk = 4;

class FakeServer {
 public:
  std::string path;

  FakeServer() {
    signal(SIGPIPE, SIG_IGN);
    const char *t = getenv("TMPDIR");
    if (!t || !*t) t = "/tmp";
    path = std::string(t) + "/mcpp-fz-" + std::to_string(getpid()) + ".sock";
    unlink(path.c_str());
    lfd_ = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, path.c_str(), sizeof(a.sun_path) - 1);
    if (lfd_ < 0 || bind(lfd_, (sockaddr *)&a, sizeof a) != 0 || listen(lfd_, 8) != 0) {
      perror("fake server");
      abort();
    }
    if (pipe(pfd_) != 0) abort();
    fcntl(pfd_[0], F_SETFL, O_NONBLOCK);
    fcntl(pfd_[1], F_SETFL, O_NONBLOCK);
  }

  // Start serving one connection with `stream` as everything the server says.
  void start(std::string stream) {
    char junk[64];
    while (read(pfd_[0], junk, sizeof junk) > 0) {}
    th_ = std::thread([this, s = std::move(stream)] {
      // Wait for the client's connection, or for finish() saying the client is gone
      // without connecting. A pending connection always wins.
      int c = -1;
      while (true) {
        pollfd p[2] = {{lfd_, POLLIN, 0}, {pfd_[0], POLLIN, 0}};
        if (poll(p, 2, -1) < 0) {
          if (errno == EINTR) continue;
          return;
        }
        if (p[0].revents & POLLIN) {
          c = accept(lfd_, nullptr, nullptr);
          if (c < 0 && errno == EINTR) continue;
          break;
        }
        if (p[1].revents) return;
      }
      if (c < 0) return;
      std::thread rd([c] {
        char buf[4096];
        while (true) {
          ssize_t n = read(c, buf, sizeof buf);
          if (n > 0) continue;
          if (n < 0 && errno == EINTR) continue;
          break;
        }
      });
      size_t off = 0;
      while (off < s.size()) {
        ssize_t n = write(c, s.data() + off, s.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += (size_t)n;
      }
      shutdown(c, SHUT_WR);
      rd.join();
      close(c);
    });
  }

  // Call after the client is gone (its objects destroyed).
  void finish() {
    char b = 1;
    (void)!write(pfd_[1], &b, 1);
    th_.join();
  }

 private:
  int lfd_ = -1;
  std::thread th_;
  int pfd_[2] = {-1, -1};
};

static inline FakeServer &server() {
  static FakeServer *s = new FakeServer();
  return *s;
}

}  // namespace fz
