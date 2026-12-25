#include "filesystem.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>

#include <unistd.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>

namespace {

// Report a failing syscall and terminate the child without flushing the
// parent's stdio buffers. No heap allocation occurs on this path.
[[noreturn]] void fail(const char* what) {
    // fprintf to stderr is async-signal-unsafe in theory, but acceptable here:
    // this runs in the cloned child before execve and we are aborting anyway.
    std::fprintf(stderr, "[filesystem] %s failed: %s\n", what, std::strerror(errno));
    _exit(EXIT_FAILURE);
}

} // namespace

void ContainerFilesystem::setup(const std::filesystem::path& rootfs_path) {
    // The caller passes an already-canonicalized absolute path. Hold onto the
    // string storage so the c_str() pointers stay valid for the whole routine.
    const std::string abs_rootfs = rootfs_path.string();
    const std::string old_root = abs_rootfs + "/.old_root";

    // 1. Mount tree privacy: make the whole tree private & recursive so that
    //    subsequent mount operations do not propagate back to the host.
    if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == -1) {
        fail("mount(MS_REC|MS_PRIVATE on /)");
    }

    // 2. Self bind-mount: pivot_root requires new_root to be a mount point.
    if (mount(abs_rootfs.c_str(), abs_rootfs.c_str(), nullptr,
              MS_BIND | MS_REC, nullptr) == -1) {
        fail("mount(MS_BIND|MS_REC rootfs)");
    }

    // 3. Old root directory: create <rootfs>/.old_root to receive the old tree.
    if (mkdir(old_root.c_str(), 0700) == -1 && errno != EEXIST) {
        fail("mkdir(.old_root)");
    }

    // 4. Pivot syscall: swap the root. Use the raw syscall; glibc has no
    //    pivot_root wrapper.
    if (syscall(SYS_pivot_root, abs_rootfs.c_str(), old_root.c_str()) == -1) {
        fail("pivot_root");
    }

    // 5. Change directory into the new root.
    if (chdir("/") == -1) {
        fail("chdir(/)");
    }

    // 6. Virtual filesystem mounts.
    //    /proc
    if (mount("proc", "/proc", "proc",
              MS_NOSUID | MS_NOEXEC | MS_NODEV, nullptr) == -1) {
        fail("mount(/proc)");
    }
    //    /sys (read-only)
    if (mount("sysfs", "/sys", "sysfs",
              MS_NOSUID | MS_NOEXEC | MS_NODEV | MS_RDONLY, nullptr) == -1) {
        fail("mount(/sys)");
    }
    //    /dev (tmpfs)
    if (mount("tmpfs", "/dev", "tmpfs",
              MS_NOSUID | MS_STRICTATIME, "mode=755") == -1) {
        fail("mount(/dev)");
    }

    // Bind-mounting essential pseudo devices
    const char* devices[] = {"null", "zero", "full", "random", "urandom"};
    for (const char* dev : devices){
        char src[64];
        char dst[64];
        std::snprintf(src, sizeof(src), "/.old_root/dev/%s", dev);
        std::snprintf(dst, sizeof(dst), "/dev/%s", dev);

        // Creating an empty file for mount target
        int fd = open(dst, O_CREAT | O_RDWR | O_CLOEXEC, 0666);
        if(fd == -1){
            fail("open(/dev/<device>)");
        }
        close(fd);

        // Bind-mounting this particular safe device from host's devtmpfs
        if(mount(src, dst, nullptr, MS_BIND, nullptr) == -1){
            fail("mount(MS_BIND /dev/<device>)");
        }
    }

    // 2. Interactive terminals ke liye /dev/pts (devpts) mount karna
    if (mkdir("/dev/pts", 0755) == -1 && errno != EEXIST) {
        fail("mkdir(/dev/pts)");
    }
    if (mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC,
            "newinstance,ptmxmode=0666,mode=0620") == -1) {
        fail("mount(/dev/pts)");
    }

    // 3. Standard file descriptors ke symlinks banana
    const struct {
        const char* target;
        const char* linkpath;
    } links[] = {
        {"/proc/self/fd", "/dev/fd"},
        {"/proc/self/fd/0", "/dev/stdin"},
        {"/proc/self/fd/1", "/dev/stdout"},
        {"/proc/self/fd/2", "/dev/stderr"},
    };

    for (const auto& l : links) {
        if (symlink(l.target, l.linkpath) == -1 && errno != EEXIST) {
            fail("symlink(/dev/...)");
        }
    }

    // 7. Cleanup: detach and remove the old root.
    if (umount2("/.old_root", MNT_DETACH) == -1) {
        fail("umount2(/.old_root)");
    }
    if (rmdir("/.old_root") == -1) {
        fail("rmdir(/.old_root)");
    }
}
