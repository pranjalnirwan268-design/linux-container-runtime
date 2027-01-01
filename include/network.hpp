#pragma once

#include <string>
#include <vector>
#include <sys/types.h>

class NetworkManager {
public:
    // Sets up the host bridge (br0), IP forwarding, NAT, and wires a veth pair
    // into the container's network namespace identified by child_pid.
    explicit NetworkManager(pid_t child_pid,
                            const std::string& container_ip = "10.0.0.2/24",
                            const std::string& bridge_name = "br0",
                            const std::string& bridge_ip = "10.0.0.1/24");

    ~NetworkManager();

    NetworkManager(const NetworkManager&) = delete;
    NetworkManager& operator=(const NetworkManager&) = delete;

    void setup();

private:
    pid_t child_pid_;
    std::string container_ip_;
    std::string bridge_name_;
    std::string bridge_ip_;
    std::string host_veth_;
    std::string container_veth_;
    bool created_ = false;

    static int run_cmd(const std::vector<std::string>& args, bool silent = false);
    static std::string gateway_from_cidr(const std::string& cidr);
    void setup_host_bridge();
};