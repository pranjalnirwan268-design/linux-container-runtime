#include "network.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

std::string detect_default_iface() {
    FILE* pipe = popen("ip route show default | awk '{print $5; exit}'", "r");
    if (!pipe) return "eth0";
    char buf[64] = {};
    std::string iface = "eth0";
    if (fgets(buf, sizeof(buf), pipe) != nullptr) {
        iface = buf;
        while (!iface.empty() && (iface.back() == '\n' || iface.back() == '\r' || iface.back() == ' ')) {
            iface.pop_back();
        }
        if (iface.empty()) iface = "eth0";
    }
    pclose(pipe);
    return iface;
}

} // namespace

NetworkManager::NetworkManager(pid_t child_pid,
                               const std::string& container_ip,
                               const std::string& bridge_name,
                               const std::string& bridge_ip)
    : child_pid_(child_pid),
      container_ip_(container_ip),
      bridge_name_(bridge_name),
      bridge_ip_(bridge_ip),
      host_veth_("veth" + std::to_string(child_pid)),
      container_veth_("vethc" + std::to_string(child_pid)) {}

NetworkManager::~NetworkManager() {
    if (created_) {
        // Best-effort cleanup; kernel normally auto-removes host_veth_ when
        // the container's netns exits and destroys the peer.
        run_cmd({"ip", "link", "del", host_veth_}, /*silent=*/true);
    }
}

std::string NetworkManager::gateway_from_cidr(const std::string& cidr) {
    auto slash = cidr.find('/');
    return (slash == std::string::npos) ? cidr : cidr.substr(0, slash);
}

int NetworkManager::run_cmd(const std::vector<std::string>& args, bool silent) {
    pid_t pid = fork();
    if (pid == -1) {
        return -1;
    }
    if (pid == 0) {
        if (silent) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull != -1) {
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
        }
        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const auto& s : args) {
            argv.push_back(const_cast<char*>(s.c_str()));
        }
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }

    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w == -1 && errno == EINTR);

    if (w == -1) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

void NetworkManager::setup_host_bridge() {
    // Create bridge only if it doesn't already exist.
    if (run_cmd({"ip", "link", "show", bridge_name_}, /*silent=*/true) != 0) {
        if (run_cmd({"ip", "link", "add", "name", bridge_name_, "type", "bridge"}) != 0) {
            throw std::runtime_error("failed to create bridge " + bridge_name_);
        }
    }

    // Assign gateway IP (ignore error if already assigned).
    run_cmd({"ip", "addr", "add", bridge_ip_, "dev", bridge_name_}, /*silent=*/true);
    if (run_cmd({"ip", "link", "set", bridge_name_, "up"}) != 0) {
        throw std::runtime_error("failed to bring up bridge " + bridge_name_);
    }

    // Enable IPv4 forwarding.
    std::ofstream fwd("/proc/sys/net/ipv4/ip_forward");
    if (fwd) {
        fwd << "1\n";
    }

    // Add NAT masquerade rule if not already present.
    const std::string ext_if = detect_default_iface();
    if (run_cmd({"iptables", "-t", "nat", "-C", "POSTROUTING",
                 "-s", "10.0.0.0/24", "-o", ext_if, "-j", "MASQUERADE"},
                /*silent=*/true) != 0) {
        run_cmd({"iptables", "-t", "nat", "-A", "POSTROUTING",
                 "-s", "10.0.0.0/24", "-o", ext_if, "-j", "MASQUERADE"});
    }

    // Allow forwarding from br0 -> external interface and return traffic back.
    if (run_cmd({"iptables", "-C", "FORWARD", "-i", bridge_name_, "-o", ext_if, "-j", "ACCEPT"},
                /*silent=*/true) != 0) {
        run_cmd({"iptables", "-A", "FORWARD", "-i", bridge_name_, "-o", ext_if, "-j", "ACCEPT"});
    }
    if (run_cmd({"iptables", "-C", "FORWARD", "-i", ext_if, "-o", bridge_name_,
                 "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
                /*silent=*/true) != 0) {
        run_cmd({"iptables", "-A", "FORWARD", "-i", ext_if, "-o", bridge_name_,
                 "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"});
    }
}

void NetworkManager::setup() {
    setup_host_bridge();

    const std::string pid_str = std::to_string(child_pid_);
    const std::string gw_ip = gateway_from_cidr(bridge_ip_);

    // 1. Create veth pair on the host.
    if (run_cmd({"ip", "link", "add", host_veth_, "type", "veth",
                 "peer", "name", container_veth_}) != 0) {
        throw std::runtime_error("failed to create veth pair");
    }
    created_ = true;

    // 2. Attach host end to bridge and bring it up.
    if (run_cmd({"ip", "link", "set", host_veth_, "master", bridge_name_}) != 0 ||
        run_cmd({"ip", "link", "set", host_veth_, "up"}) != 0) {
        throw std::runtime_error("failed to attach host veth to bridge");
    }

    // 3. Move container end into the child's network namespace.
    if (run_cmd({"ip", "link", "set", container_veth_, "netns", pid_str}) != 0) {
        throw std::runtime_error("failed to move veth into container netns");
    }

    // 4. Configure loopback, eth0, IP, and default route inside container netns.
    auto in_netns = [&](const std::vector<std::string>& cmd) {
        std::vector<std::string> full = {"nsenter", "-t", pid_str, "-n"};
        full.insert(full.end(), cmd.begin(), cmd.end());
        if (run_cmd(full) != 0) {
            throw std::runtime_error("failed configuring container netns");
        }
    };

    in_netns({"ip", "link", "set", "lo", "up"});
    in_netns({"ip", "link", "set", container_veth_, "name", "eth0"});
    in_netns({"ip", "addr", "add", container_ip_, "dev", "eth0"});
    in_netns({"ip", "link", "set", "eth0", "up"});
    in_netns({"ip", "route", "add", "default", "via", gw_ip});
}