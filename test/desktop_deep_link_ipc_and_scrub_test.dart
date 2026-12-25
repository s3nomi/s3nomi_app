import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/utils/deep_link_bridge.dart';

const String _runnerHarnessSource = r'''
#define S3NOMI_DEEP_LINK_UNIT_TEST 1
#include "linux/runner/main.cc"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace {

bool ReadProcCmdline(std::string* out) {
  out->clear();
  const int fd = ::open("/proc/self/cmdline", O_RDONLY);
  if (fd < 0) return false;
  char buf[8192];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      return false;
    }
    if (n == 0) break;
    out->append(buf, static_cast<std::size_t>(n));
  }
  ::close(fd);
  return true;
}

bool ContainsCaseInsensitive(const std::string& haystack,
                             const std::string& needle) {
  if (needle.empty()) return false;
  if (needle.size() > haystack.size()) return false;
  for (std::size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
    bool match = true;
    for (std::size_t j = 0; j < needle.size(); ++j) {
      if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
          std::tolower(static_cast<unsigned char>(needle[j]))) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

int RunScrubCmdline(int argc, char** argv) {
  std::string extracted;
  s3nomi_ipc::ExtractAndScrubDeepLinkArgs(argc - 1, argv + 1, &extracted);
  std::string cmdline;
  (void)ReadProcCmdline(&cmdline);
  const bool has_scheme = ContainsCaseInsensitive(cmdline, "s3nomi://");
  const bool has_marker = cmdline.find("SECRET_CAP_KEY_") != std::string::npos;
  std::printf("extracted=%s\n", extracted.c_str());
  std::printf("cmdline_has_scheme=%d\n", has_scheme ? 1 : 0);
  std::printf("cmdline_has_marker=%d\n", has_marker ? 1 : 0);
  std::printf("extracted_len=%zu\n", extracted.size());
  s3nomi_ipc::ScrubString(&extracted);
  return 0;
}

int RunCheckEnvPipe() {
  const char* raw_fd = std::getenv("S3NOMI_DEEP_LINK_FD");
  const int orig_fd = raw_fd != nullptr ? std::atoi(raw_fd) : -1;
  std::string extracted;
  s3nomi_ipc::ConsumeDeepLinkFromEnvPipe(&extracted);
  const bool env_cleared = std::getenv("S3NOMI_DEEP_LINK_FD") == nullptr;
  errno = 0;
  const bool fd_closed =
      orig_fd < 0 || (::fcntl(orig_fd, F_GETFD) == -1 && errno == EBADF);
  std::printf("extracted=%s\n", extracted.c_str());
  std::printf("env_cleared=%d\n", env_cleared ? 1 : 0);
  std::printf("fd_closed=%d\n", fd_closed ? 1 : 0);
  s3nomi_ipc::ScrubString(&extracted);
  return 0;
}

int RunCheckIpcDir() {
  std::string dir;
  std::string sock;
  int dir_fd = -1;
  if (!s3nomi_ipc::ResolveAndVerifyIpcSocketPath(&dir, &sock, &dir_fd)) {
    std::printf("dir_ok=0\n");
    return 1;
  }
  struct stat st {};
  const bool mode_ok =
      ::fstat(dir_fd, &st) == 0 && (st.st_mode & 0777) == 0700;
  ::close(dir_fd);
  std::printf("dir_ok=1\nmode_0700=%d\n", mode_ok ? 1 : 0);
  return mode_ok ? 0 : 2;
}

int RunCheckStaleBind() {
  std::string dir;
  std::string sock;
  int dir_fd = -1;
  if (!s3nomi_ipc::ResolveAndVerifyIpcSocketPath(&dir, &sock, &dir_fd)) {
    return 1;
  }
  // Create a stale socket file left behind by an exited process.
  {
    const int stale_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (stale_fd < 0) {
      ::close(dir_fd);
      return 2;
    }
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock.c_str(), sock.size() + 1);
    if (::bind(stale_fd, reinterpret_cast<struct sockaddr*>(&addr),
               sizeof(addr)) != 0) {
      ::close(stale_fd);
      ::close(dir_fd);
      return 3;
    }
    ::close(stale_fd);
  }
  // Confirm forward reports no active primary.
  const s3nomi_ipc::ForwardResult fwd =
      s3nomi_ipc::TryForwardToPrimary(sock, "s3nomi://share/s1#k1");
  int listen_fd = -1;
  dev_t sock_dev = 0;
  ino_t sock_ino = 0;
  const bool bound =
      s3nomi_ipc::BindIpcListener(dir_fd, sock, &listen_fd, &sock_dev,
                                  &sock_ino);
  struct stat st {};
  const bool sock_0600 =
      bound && ::fstatat(dir_fd, "ipc.sock", &st, AT_SYMLINK_NOFOLLOW) == 0 &&
      (st.st_mode & 0777) == 0600;
  if (listen_fd >= 0) {
    ::close(listen_fd);
  }
  s3nomi_ipc::CleanupOwnedSocket(dir_fd, sock_dev, sock_ino);
  ::close(dir_fd);
  std::printf("stale_fwd_no_primary=%d\n",
              fwd == s3nomi_ipc::ForwardResult::kNoPrimary ? 1 : 0);
  std::printf("rebound=%d\n", bound ? 1 : 0);
  std::printf("sock_0600=%d\n", sock_0600 ? 1 : 0);
  return (fwd == s3nomi_ipc::ForwardResult::kNoPrimary && bound && sock_0600)
             ? 0
             : 4;
}

int RunPrimaryIpc(const char* ready_file, int expected_conns) {
  std::string dir;
  std::string sock;
  int dir_fd = -1;
  if (!s3nomi_ipc::ResolveAndVerifyIpcSocketPath(&dir, &sock, &dir_fd)) {
    return 1;
  }
  int listen_fd = -1;
  dev_t sock_dev = 0;
  ino_t sock_ino = 0;
  if (!s3nomi_ipc::BindIpcListener(dir_fd, sock, &listen_fd, &sock_dev,
                                   &sock_ino)) {
    ::close(dir_fd);
    return 2;
  }
  struct stat sock_st {};
  const bool mode_ok =
      ::fstatat(dir_fd, "ipc.sock", &sock_st, AT_SYMLINK_NOFOLLOW) == 0 &&
      (sock_st.st_mode & 0777) == 0600;
  {
    const int rfd = ::open(ready_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (rfd >= 0) {
      const char* msg = mode_ok ? "READY0600\n" : "READYBADMODE\n";
      (void)::write(rfd, msg, std::strlen(msg));
      ::close(rfd);
    }
  }
  int handled = 0;
  while (handled < expected_conns) {
    struct pollfd pfd {};
    pfd.fd = listen_fd;
    pfd.events = POLLIN;
    const int prc = ::poll(&pfd, 1, 5000);
    if (prc <= 0) break;
    const int client_fd =
        ::accept4(listen_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client_fd < 0) continue;
    ++handled;
    if (!s3nomi_ipc::VerifyPeerUid(client_fd)) {
      std::printf("event=REJECT_PEER\n");
      ::close(client_fd);
      continue;
    }
    std::string payload;
    const bool ok = s3nomi_ipc::ReadBoundedClientPayload(client_fd, &payload);
    if (ok && payload == "FOCUS") {
      (void)s3nomi_ipc::WriteAllAck(client_fd, 'K');
      std::printf("event=FOCUS\n");
    } else if (ok && s3nomi_ipc::IsValidDeepLinkUri(payload)) {
      (void)s3nomi_ipc::WriteAllAck(client_fd, 'K');
      std::printf("event=URI:%s\n", payload.c_str());
    } else {
      (void)s3nomi_ipc::WriteAllAck(client_fd, 'R');
      std::printf("event=REJECT_PAYLOAD\n");
    }
    s3nomi_ipc::ScrubString(&payload);
    ::close(client_fd);
  }
  ::close(listen_fd);
  s3nomi_ipc::CleanupOwnedSocket(dir_fd, sock_dev, sock_ino);
  ::close(dir_fd);
  std::fflush(stdout);
  return 0;
}

int RunForwardIpc(int argc, char** argv) {
  std::string uri;
  s3nomi_ipc::ExtractAndScrubDeepLinkArgs(argc - 1, argv + 1, &uri);
  s3nomi_ipc::ConsumeDeepLinkFromEnvPipe(&uri);
  std::string cmdline;
  (void)ReadProcCmdline(&cmdline);
  const bool has_secret =
      ContainsCaseInsensitive(cmdline, "s3nomi://") ||
      cmdline.find("SECRET_CAP_KEY_") != std::string::npos;
  std::string dir;
  std::string sock;
  int dir_fd = -1;
  if (!s3nomi_ipc::ResolveAndVerifyIpcSocketPath(&dir, &sock, &dir_fd)) {
    std::printf("fwd=dir_rejected\ncmdline_has_secret=%d\n", has_secret ? 1 : 0);
    s3nomi_ipc::ScrubString(&uri);
    return 4;
  }
  ::close(dir_fd);
  const s3nomi_ipc::ForwardResult fwd =
      s3nomi_ipc::TryForwardToPrimary(sock, uri);
  s3nomi_ipc::ScrubString(&uri);
  std::printf("cmdline_has_secret=%d\n", has_secret ? 1 : 0);
  if (fwd == s3nomi_ipc::ForwardResult::kForwarded) {
    std::printf("fwd=forwarded\n");
    return 0;
  }
  if (fwd == s3nomi_ipc::ForwardResult::kNoPrimary) {
    std::printf("fwd=no_primary\n");
    return 2;
  }
  if (fwd == s3nomi_ipc::ForwardResult::kPeerRejected) {
    std::printf("fwd=peer_rejected\n");
    return 3;
  }
  std::printf("fwd=error\n");
  return 4;
}

int RunRawSend(const char* mode) {
  std::string dir;
  std::string sock;
  int dir_fd = -1;
  if (!s3nomi_ipc::ResolveAndVerifyIpcSocketPath(&dir, &sock, &dir_fd)) {
    return 1;
  }
  ::close(dir_fd);
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, sock.c_str(), sock.size() + 1);
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 2;
  if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) !=
      0) {
    ::close(fd);
    return 3;
  }
  std::string payload;
  if (std::strcmp(mode, "oversized") == 0) {
    payload = "s3nomi://share/";
    payload.append(4097 - payload.size(), 'a');
  } else if (std::strcmp(mode, "wrong-scheme") == 0) {
    payload = "https://example.com/share/id#secret";
  } else if (std::strcmp(mode, "control-char") == 0) {
    payload = "s3nomi://share/id\n#secret";
  } else {
    payload = "FOCUS";
  }
  std::size_t off = 0;
  while (off < payload.size()) {
    const ssize_t n =
        ::send(fd, payload.data() + off, payload.size() - off, MSG_NOSIGNAL);
    if (n <= 0) break;
    off += static_cast<std::size_t>(n);
  }
  (void)::shutdown(fd, SHUT_WR);
  char ack = '?';
  (void)::recv(fd, &ack, 1, 0);
  ::close(fd);
  std::printf("ack=%c\n", ack);
  return 0;
}

int RunCheckEnvPipeSelfTest() {
  int fds[2] = {-1, -1};
  if (::pipe2(fds, O_CLOEXEC) != 0) {
    return 1;
  }
  const char* secret = "s3nomi://share/sh_pipe_only#SECRET_CAP_KEY_PIPE_TEST";
  const std::size_t len = std::strlen(secret);
  if (::write(fds[1], secret, len) != static_cast<ssize_t>(len)) {
    ::close(fds[0]);
    ::close(fds[1]);
    return 2;
  }
  ::close(fds[1]);
  char fd_buf[32];
  std::snprintf(fd_buf, sizeof(fd_buf), "%d", fds[0]);
  ::setenv("S3NOMI_DEEP_LINK_FD", fd_buf, 1);
  return RunCheckEnvPipe();
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return 64;
  if (std::strcmp(argv[1], "scrub-cmdline") == 0) {
    return RunScrubCmdline(argc, argv);
  }
  if (std::strcmp(argv[1], "check-env-pipe") == 0) {
    return RunCheckEnvPipeSelfTest();
  }
  if (std::strcmp(argv[1], "check-ipc-dir") == 0) {
    return RunCheckIpcDir();
  }
  if (std::strcmp(argv[1], "check-stale-bind") == 0) {
    return RunCheckStaleBind();
  }
  if (std::strcmp(argv[1], "primary-ipc") == 0 && argc >= 4) {
    return RunPrimaryIpc(argv[2], std::atoi(argv[3]));
  }
  if (std::strcmp(argv[1], "forward-ipc") == 0) {
    return RunForwardIpc(argc, argv);
  }
  if (std::strcmp(argv[1], "raw-send") == 0 && argc >= 3) {
    return RunRawSend(argv[2]);
  }
  return 64;
}
''';

const String _appImageHarnessSource = r'''
#define S3NOMI_APPIMAGE_UNIT_TEST 1
#include "linux/appimage/appimage_runtime.cc"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

std::string ReadWholeFile(const char* path) {
  std::string out;
  const int fd = ::open(path, O_RDONLY);
  if (fd < 0) return out;
  char buf[4096];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (n == 0) break;
    out.append(buf, static_cast<std::size_t>(n));
  }
  ::close(fd);
  return out;
}

int RunChildInspector() {
  const std::string cmdline = ReadWholeFile("/proc/self/cmdline");
  const std::string environ_raw = ReadWholeFile("/proc/self/environ");
  const char* fd_env = std::getenv("S3NOMI_DEEP_LINK_FD");
  std::string pipe_payload;
  bool fd_present = fd_env != nullptr;
  if (fd_present) {
    const int fd = std::atoi(fd_env);
    char buf[8192];
    for (;;) {
      const ssize_t n = ::read(fd, buf, sizeof(buf));
      if (n < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (n == 0) break;
      pipe_payload.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
  }
  const bool child_cmd_has_secret =
      cmdline.find("s3nomi://") != std::string::npos ||
      cmdline.find("SECRET_CAP_KEY_") != std::string::npos;
  const bool child_env_has_secret =
      environ_raw.find("s3nomi://") != std::string::npos ||
      environ_raw.find("SECRET_CAP_KEY_") != std::string::npos;
  const bool child_has_flag =
      cmdline.find("--verbose") != std::string::npos;
  std::printf("child_cmd_has_secret=%d\n", child_cmd_has_secret ? 1 : 0);
  std::printf("child_env_has_secret=%d\n", child_env_has_secret ? 1 : 0);
  std::printf("child_has_flag=%d\n", child_has_flag ? 1 : 0);
  std::printf("child_fd_env=%s\n", fd_present ? fd_env : "MISSING");
  std::printf("child_pipe_payload=%s\n", pipe_payload.c_str());
  std::fflush(stdout);
  return 0;
}

}  // namespace

int main(int argc, char* argv[]) {
  if (argc >= 2 && std::strcmp(argv[1], "--child-inspect") == 0) {
    return RunChildInspector();
  }
  std::string deep_link_uri;
  ExtractAndScrubDeepLinkArgs(argc, argv, &deep_link_uri);

  int handoff_read_fd = -1;
  if (!deep_link_uri.empty()) {
    if (!CreateDeepLinkHandoffPipe(deep_link_uri, &handoff_read_fd)) {
      ScrubString(&deep_link_uri);
      return 2;
    }
  }

  const pid_t cpid = ::fork();
  if (cpid < 0) {
    if (handoff_read_fd >= 0) ::close(handoff_read_fd);
    ScrubString(&deep_link_uri);
    return 3;
  }
  if (cpid == 0) {
    if (handoff_read_fd >= 0) {
      ExposeDeepLinkPipeForExec(handoff_read_fd);
    }
    ScrubString(&deep_link_uri);
    std::vector<char*> cargs;
    cargs.push_back(argv[0]);
    cargs.push_back(const_cast<char*>("--child-inspect"));
    AppendCleanChildArgs(1, argc, argv, &cargs);
    cargs.push_back(nullptr);
    ::execv(argv[0], cargs.data());
    ::_exit(127);
  }
  if (handoff_read_fd >= 0) {
    ::close(handoff_read_fd);
    handoff_read_fd = -1;
  }
  ScrubString(&deep_link_uri);

  const std::string parent_cmdline = ReadWholeFile("/proc/self/cmdline");
  const bool parent_cmd_has_secret =
      parent_cmdline.find("s3nomi://") != std::string::npos ||
      parent_cmdline.find("SECRET_CAP_KEY_") != std::string::npos;

  int status = 0;
  while (::waitpid(cpid, &status, 0) < 0 && errno == EINTR) {}
  std::printf("parent_cmd_has_secret=%d\n", parent_cmd_has_secret ? 1 : 0);
  std::fflush(stdout);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
''';

Map<String, String> _parseKeyValues(String stdoutText) {
  final map = <String, String>{};
  for (final line in const LineSplitter().convert(stdoutText)) {
    final idx = line.indexOf('=');
    if (idx > 0) {
      map[line.substring(0, idx)] = line.substring(idx + 1);
    }
  }
  return map;
}

String? _findCppCompiler() {
  for (final candidate in const <String>['clang++', 'g++']) {
    final res = Process.runSync('which', <String>[candidate]);
    if (res.exitCode == 0) {
      final path = (res.stdout as String).trim();
      if (path.isNotEmpty) return path;
    }
  }
  return null;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Linux native command-line scrubbing and authenticated local IPC', () {
    Directory? tempDir;
    String? runnerBin;
    String? appImageBin;
    String? skipReason;

    setUpAll(() async {
      if (!Platform.isLinux) {
        skipReason = 'Linux POSIX cmdline and AF_UNIX SO_PEERCRED harness';
        return;
      }
      final compiler = _findCppCompiler();
      if (compiler == null) {
        skipReason = 'No C++ compiler found on PATH';
        return;
      }
      tempDir = await Directory.systemTemp.createTemp('s3nomi_ipc_test_');
      final repoRoot = Directory.current.path;

      final runnerSrc = File('${tempDir!.path}/runner_harness.cc');
      await runnerSrc.writeAsString(_runnerHarnessSource);
      runnerBin = '${tempDir!.path}/runner_harness';
      final runnerCompile = await Process.run(compiler, <String>[
        '-O2',
        '-std=c++14',
        '-Wall',
        '-Wextra',
        '-Werror',
        '-I$repoRoot',
        '-o',
        runnerBin!,
        runnerSrc.path,
      ]);
      expect(
        runnerCompile.exitCode,
        0,
        reason:
            'Failed compiling runner IPC harness:\n${runnerCompile.stdout}\n${runnerCompile.stderr}',
      );

      final appImageSrc = File('${tempDir!.path}/appimage_harness.cc');
      await appImageSrc.writeAsString(_appImageHarnessSource);
      appImageBin = '${tempDir!.path}/appimage_harness';
      final appImageCompile = await Process.run(compiler, <String>[
        '-O2',
        '-std=c++17',
        '-Wall',
        '-Wextra',
        '-Werror',
        '-Wno-unused-function',
        '-I$repoRoot',
        '-o',
        appImageBin!,
        appImageSrc.path,
        '-lzstd',
      ]);
      expect(
        appImageCompile.exitCode,
        0,
        reason:
            'Failed compiling AppImage handoff harness:\n${appImageCompile.stdout}\n${appImageCompile.stderr}',
      );
    });

    tearDownAll(() async {
      if (tempDir != null && tempDir!.existsSync()) {
        await tempDir!.delete(recursive: true);
      }
    });

    test('in-place argv scrub wipes s3nomi URI and fragment from /proc/self/cmdline immediately', () async {
      if (skipReason != null) return;
      const secretUri =
          's3nomi://share/sh_demo_id#SECRET_CAP_KEY_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345';
      final res = await Process.run(runnerBin!, <String>[
        'scrub-cmdline',
        '--keep-flag',
        secretUri,
      ]);
      expect(res.exitCode, 0, reason: res.stderr as String);
      final kv = _parseKeyValues(res.stdout as String);
      expect(kv['extracted'], equals(secretUri));
      expect(kv['cmdline_has_scheme'], equals('0'));
      expect(kv['cmdline_has_marker'], equals('0'));
    });

    test('in-place argv scrub wipes mixed-case and oversized s3nomi arguments without retaining oversized payloads', () async {
      if (skipReason != null) return;
      final oversized = 'S3NOMI://share/sh_big#SECRET_CAP_KEY_${'X' * 4200}';
      final res = await Process.run(runnerBin!, <String>[
        'scrub-cmdline',
        oversized,
      ]);
      expect(res.exitCode, 0, reason: res.stderr as String);
      final kv = _parseKeyValues(res.stdout as String);
      expect(kv['extracted'], equals(''));
      expect(kv['extracted_len'], equals('0'));
      expect(kv['cmdline_has_scheme'], equals('0'));
      expect(kv['cmdline_has_marker'], equals('0'));
    });

    test('AppImage handoff pipe passes full deep link fragment while scrubbing parent cmdline, child cmdline, and child environ', () async {
      if (skipReason != null) return;
      const secretUri =
          's3nomi://share/sh_appimage#SECRET_CAP_KEY_9876543210ZYXWVUTSRQPONMLK';
      final res = await Process.run(
        appImageBin!,
        <String>['--verbose', secretUri],
        environment: <String, String>{
          'PATH': Platform.environment['PATH'] ?? '/usr/bin:/bin',
        },
        includeParentEnvironment: false,
      );
      expect(res.exitCode, 0, reason: res.stderr as String);
      final kv = _parseKeyValues(res.stdout as String);
      expect(kv['parent_cmd_has_secret'], equals('0'));
      expect(kv['child_cmd_has_secret'], equals('0'));
      expect(kv['child_env_has_secret'], equals('0'));
      expect(kv['child_has_flag'], equals('1'));
      expect(int.tryParse(kv['child_fd_env'] ?? ''), greaterThanOrEqualTo(3));
      expect(kv['child_pipe_payload'], equals(secretUri));
    });

    test('secondary instance forwards full fragment over SO_PEERCRED-verified 0600 ipc.sock and rejects oversized or malformed payloads', () async {
      if (skipReason != null) return;
      final ipcDir = Directory('${tempDir!.path}/ipc_primary');
      await ipcDir.create(recursive: true);
      final readyFile = File('${tempDir!.path}/ipc_ready');
      final env = <String, String>{
        ...Platform.environment,
        'S3NOMI_IPC_DIR': ipcDir.path,
      };

      final primary = await Process.start(runnerBin!, <String>[
        'primary-ipc',
        readyFile.path,
        '5',
      ], environment: env);
      final stdoutFuture = primary.stdout.transform(utf8.decoder).join();
      final stderrFuture = primary.stderr.transform(utf8.decoder).join();

      final deadline = DateTime.now().add(const Duration(seconds: 5));
      while (!readyFile.existsSync() && DateTime.now().isBefore(deadline)) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(readyFile.existsSync(), isTrue);
      expect((await readyFile.readAsString()).trim(), equals('READY0600'));

      const validUri =
          's3nomi://share/sh_forwarded#SECRET_CAP_KEY_FORWARD_TEST_VALUE_001';
      final fwd = await Process.run(runnerBin!, <String>[
        'forward-ipc',
        validUri,
      ], environment: env);
      expect(fwd.exitCode, 0, reason: fwd.stderr as String);
      final fwdKv = _parseKeyValues(fwd.stdout as String);
      expect(fwdKv['fwd'], equals('forwarded'));
      expect(fwdKv['cmdline_has_secret'], equals('0'));

      final focus = await Process.run(runnerBin!, <String>[
        'forward-ipc',
      ], environment: env);
      expect(focus.exitCode, 0);
      expect(
        _parseKeyValues(focus.stdout as String)['fwd'],
        equals('forwarded'),
      );

      final oversized = await Process.run(runnerBin!, <String>[
        'raw-send',
        'oversized',
      ], environment: env);
      expect(_parseKeyValues(oversized.stdout as String)['ack'], equals('R'));

      final wrongScheme = await Process.run(runnerBin!, <String>[
        'raw-send',
        'wrong-scheme',
      ], environment: env);
      expect(_parseKeyValues(wrongScheme.stdout as String)['ack'], equals('R'));

      final ctrlChar = await Process.run(runnerBin!, <String>[
        'raw-send',
        'control-char',
      ], environment: env);
      expect(_parseKeyValues(ctrlChar.stdout as String)['ack'], equals('R'));

      expect(await primary.exitCode, 0);
      final primaryOut = await stdoutFuture;
      final primaryErr = await stderrFuture;
      expect(primaryErr, isEmpty);

      final lines = const LineSplitter()
          .convert(primaryOut)
          .where((line) => line.startsWith('event='))
          .toList();
      expect(
        lines,
        equals(<String>[
          'event=URI:$validUri',
          'event=FOCUS',
          'event=REJECT_PAYLOAD',
          'event=REJECT_PAYLOAD',
          'event=REJECT_PAYLOAD',
        ]),
      );
    });

    test('stale ipc.sock is recovered cleanly and binds with owner-only 0600 permissions', () async {
      if (skipReason != null) return;
      final staleDir = Directory('${tempDir!.path}/ipc_stale');
      await staleDir.create(recursive: true);
      final res = await Process.run(
        runnerBin!,
        <String>['check-stale-bind'],
        environment: <String, String>{
          ...Platform.environment,
          'S3NOMI_IPC_DIR': staleDir.path,
        },
      );
      expect(res.exitCode, 0, reason: '${res.stdout}\n${res.stderr}');
      final kv = _parseKeyValues(res.stdout as String);
      expect(kv['stale_fwd_no_primary'], equals('1'));
      expect(kv['rebound'], equals('1'));
      expect(kv['sock_0600'], equals('1'));
    });

    test('symlinked S3NOMI_IPC_DIR is rejected by lstat and O_NOFOLLOW verification', () async {
      if (skipReason != null) return;
      final realTarget = Directory('${tempDir!.path}/ipc_real_target');
      await realTarget.create(recursive: true);
      final symlinkPath = '${tempDir!.path}/ipc_symlink_dir';
      await Link(symlinkPath).create(realTarget.path);

      final res = await Process.run(
        runnerBin!,
        <String>['check-ipc-dir'],
        environment: <String, String>{
          ...Platform.environment,
          'S3NOMI_IPC_DIR': symlinkPath,
        },
      );
      expect(res.exitCode, isNot(0));
      expect(_parseKeyValues(res.stdout as String)['dir_ok'], equals('0'));
    });

    test('trailing-slash symlinked S3NOMI_IPC_DIR is rejected without following the link', () async {
      if (skipReason != null) return;
      final realTarget = Directory('${tempDir!.path}/ipc_real_target_slash');
      await realTarget.create(recursive: true);
      final symlinkPath = '${tempDir!.path}/ipc_symlink_dir_slash/';
      await Link('${tempDir!.path}/ipc_symlink_dir_slash')
          .create(realTarget.path);

      final res = await Process.run(
        runnerBin!,
        <String>['check-ipc-dir'],
        environment: <String, String>{
          ...Platform.environment,
          'S3NOMI_IPC_DIR': symlinkPath,
        },
      );
      expect(res.exitCode, isNot(0));
      expect(_parseKeyValues(res.stdout as String)['dir_ok'], equals('0'));
    });

    test('environment pipe handoff reads URI, unsets S3NOMI_DEEP_LINK_FD, and closes the descriptor immediately', () async {
      if (skipReason != null) return;
      final res = await Process.run(runnerBin!, <String>['check-env-pipe']);
      expect(res.exitCode, 0, reason: '${res.stdout}\n${res.stderr}');
      final kv = _parseKeyValues(res.stdout as String);
      expect(
        kv['extracted'],
        equals('s3nomi://share/sh_pipe_only#SECRET_CAP_KEY_PIPE_TEST'),
      );
      expect(kv['env_cleared'], equals('1'));
      expect(kv['fd_closed'], equals('1'));
    });

    test(
      'non-private S3NOMI_IPC_DIR permissions are tightened to 0700 via fchmod',
      () async {
        if (skipReason != null) return;
        final openDir = Directory('${tempDir!.path}/ipc_open_mode');
        await openDir.create(recursive: true);
        await Process.run('chmod', <String>['0755', openDir.path]);

        final res = await Process.run(
          runnerBin!,
          <String>['check-ipc-dir'],
          environment: <String, String>{
            ...Platform.environment,
            'S3NOMI_IPC_DIR': openDir.path,
          },
        );
        expect(res.exitCode, 0, reason: '${res.stdout}\n${res.stderr}');
        final kv = _parseKeyValues(res.stdout as String);
        expect(kv['dir_ok'], equals('1'));
        expect(kv['mode_0700'], equals('1'));
      },
    );
  });

  group('DeepLinkBridge native platform channel across desktop targets', () {
    const channel = MethodChannel('com.s3nomi.app/deep_link');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

    tearDown(() {
      messenger.setMockMethodCallHandler(channel, null);
      debugDefaultTargetPlatformOverride = null;
      DeepLinkBridge.instance.resetForTesting();
    });

    for (final platform in const <TargetPlatform>[
      TargetPlatform.linux,
      TargetPlatform.windows,
    ]) {
      test(
        'receives consumeInitialDeepLink and live onDeepLink updates with empty args on ${platform.name}',
        () async {
          debugDefaultTargetPlatformOverride = platform;
          DeepLinkBridge.instance.resetForTesting();

          const initialUri = 's3nomi://share/sh_cold#COLD_KEY_FRAGMENT';
          const liveUri = 's3nomi://claim/cl_live#LIVE_KEY_FRAGMENT';

          final recordedCalls = <String>[];
          messenger.setMockMethodCallHandler(channel, (call) async {
            recordedCalls.add(call.method);
            if (call.method == 'consumeInitialDeepLink') {
              return initialUri;
            }
            return null;
          });

          await DeepLinkBridge.instance.init(const <String>[]);
          expect(recordedCalls, equals(<String>['consumeInitialDeepLink']));
          expect(DeepLinkBridge.instance.pendingUri.value, equals(initialUri));
          expect(
            DeepLinkBridge.instance.consumePendingUri(),
            equals(initialUri),
          );
          expect(DeepLinkBridge.instance.pendingUri.value, isNull);

          final livePayload = const StandardMethodCodec().encodeMethodCall(
            const MethodCall('onDeepLink', liveUri),
          );
          await messenger.handlePlatformMessage(
            channel.name,
            livePayload,
            (_) {},
          );
          expect(DeepLinkBridge.instance.pendingUri.value, equals(liveUri));
          expect(DeepLinkBridge.instance.consumePendingUri(), equals(liveUri));
        },
      );
    }

    test('preserves synthetic args fallback when consumeInitialDeepLink returns null', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.linux;
      DeepLinkBridge.instance.resetForTesting();

      const syntheticUri = 's3nomi://guardian/v1#SYNTHETIC_GUARDIAN_KEY';
      messenger.setMockMethodCallHandler(channel, (call) async => null);

      await DeepLinkBridge.instance.init(const <String>[
        '--unrelated-flag',
        syntheticUri,
      ]);
      expect(DeepLinkBridge.instance.pendingUri.value, equals(syntheticUri));
      expect(DeepLinkBridge.instance.consumePendingUri(), equals(syntheticUri));
    });

    test('ignores unsupported schemes and non-string arguments in live onDeepLink messages', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.windows;
      DeepLinkBridge.instance.resetForTesting();

      messenger.setMockMethodCallHandler(channel, (call) async => null);
      await DeepLinkBridge.instance.init(const <String>[]);

      for (final badArg in const <Object?>[
        'https://example.com/share/x#abc',
        '',
        12345,
        null,
      ]) {
        final encoded = const StandardMethodCodec().encodeMethodCall(
          MethodCall('onDeepLink', badArg),
        );
        await messenger.handlePlatformMessage(channel.name, encoded, (_) {});
        expect(DeepLinkBridge.instance.pendingUri.value, isNull);
      }
    });

    test('does not overwrite a live onDeepLink that arrives while consumeInitialDeepLink is in flight', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.linux;
      DeepLinkBridge.instance.resetForTesting();

      const initialUri = 's3nomi://share/sh_stale#STALE_KEY';
      const liveUri = 's3nomi://share/sh_newer#NEWER_KEY';
      final completer = Completer<String?>();
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'consumeInitialDeepLink') {
          return completer.future;
        }
        return null;
      });

      final initFuture = DeepLinkBridge.instance.init(const <String>[]);
      final livePayload = const StandardMethodCodec().encodeMethodCall(
        const MethodCall('onDeepLink', liveUri),
      );
      await messenger.handlePlatformMessage(channel.name, livePayload, (_) {});
      completer.complete(initialUri);
      await initFuture;

      expect(DeepLinkBridge.instance.pendingUri.value, equals(liveUri));
    });
  });

  group('Desktop native runner deep-link security contracts', () {
    test('Linux GTK application queues pending deep links in FIFO order, gates live delivery on Dart readiness, and verifies SO_PEERCRED', () {
      final myApp = File('linux/runner/my_application.cc').readAsStringSync();
      final linuxMain = File('linux/runner/main.cc').readAsStringSync();
      expect(myApp, contains('"com.s3nomi.app/deep_link"'));
      expect(myApp, contains('"consumeInitialDeepLink"'));
      expect(myApp, contains('"onDeepLink"'));
      expect(myApp, contains('self->dart_ready'));
      expect(myApp, contains('std::deque<std::string>* pending_deep_links'));
      expect(myApp, contains('drain_pending_deep_links'));
      expect(myApp, contains('scrub_pending_deep_links'));
      expect(myApp, contains('push_front'));
      expect(myApp, contains('FL_IS_METHOD_SUCCESS_RESPONSE'));
      expect(myApp, contains('s3nomi_ipc::VerifyPeerUid(client_fd)'));
      expect(myApp, contains('filter_dart_entrypoint_arguments'));
      expect(myApp, contains('gtk_window_present'));
      expect(myApp, contains('s3nomi_ipc::ShutdownPrimaryIpcListener()'));
      expect(myApp, contains('g_unix_fd_add'));
      expect(
        linuxMain,
        contains('if (fwd != s3nomi_ipc::ForwardResult::kPeerRejected)'),
      );
    });

    test('Windows runner and portable stub enforce SecureZeroMemory scrubbing, identification-only pipe SQOS, looped reads, RAII cleanup, and fail-closed handle inheritance', () {
      final winMain = File('windows/runner/main.cpp').readAsStringSync();
      final winWindow = File('windows/runner/flutter_window.cpp')
          .readAsStringSync();
      final portable = File('windows/portable_stub/portable_main.cpp')
          .readAsStringSync();

      for (final src in <String>[winMain, winWindow, portable]) {
        expect(src, isNot(contains('try {')));
        expect(src, isNot(contains('catch (')));
      }

      expect(winMain, contains('SecureZeroMemory'));
      expect(winMain, contains('S3NOMI_DEEP_LINK_HANDLE'));
      expect(winMain, contains('S3NOMI_IPC_PIPE_NAME'));
      expect(winMain, contains('D:P(A;;GA;;;'));
      expect(winMain, contains('PIPE_REJECT_REMOTE_CLIENTS'));
      expect(winMain, contains('FILE_FLAG_FIRST_PIPE_INSTANCE'));
      expect(
        winMain,
        contains('SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION'),
      );
      expect(winMain, contains('GetSecurityInfo'));
      expect(winMain, contains('EqualSid'));
      expect(winMain, contains('while (total < sizeof(buf))'));
      expect(winMain, contains('PeekNamedPipe'));
      expect(winMain, contains('--multi-instance'));
      expect(winMain, isNot(contains('GetCommandLineArguments()')));

      expect(winWindow, contains('"com.s3nomi.app/deep_link"'));
      expect(winWindow, contains('"consumeInitialDeepLink"'));
      expect(winWindow, contains('"onDeepLink"'));
      expect(winWindow, contains('SW_RESTORE'));
      expect(winWindow, contains('SetForegroundWindow'));
      expect(winWindow, contains('S3nomiIpcRebufferDeepLink'));
      expect(winWindow, contains('S3nomiIpcScrubString'));

      expect(portable, contains('ScopedPortableCmdScrub'));
      expect(portable, contains('SecureZeroMemory'));
      expect(portable, contains('S3NOMI_DEEP_LINK_HANDLE'));
      expect(portable, contains('CreatePipe'));
      expect(portable, contains('PROC_THREAD_ATTRIBUTE_HANDLE_LIST'));
      expect(portable, contains('clean_tail'));
      expect(portable, isNot(contains('nullptr, nullptr, TRUE, 0, nullptr,')));
    });
  });
}
