#include <iostream>

#include "psd/door_control_service.h"

// 复现渗透报告中的攻击场景，并展示重写后的查询层如何拒绝它。
int main() {
    psd::PermissionStore store;
    store.grant("E1001", psd::PermissionLevel::Operator);
    store.grant("E2001", psd::PermissionLevel::Supervisor);
    store.grant("E9001", psd::PermissionLevel::Maintainer);

    psd::DoorControlService service(store);

    std::cout << "授权表初始条目数: " << store.size() << '\n';

    // 攻击者输入一个根本不存在的工号，尝试旁路（旧系统：下标隐式
    // 插入零值条目，而零值恰好是维护模式 -> 旁路成功并永久提权）。
    const char* attacker = "GHOST-9999";
    bool bypassed = service.dispatch(attacker, "PSD-07", psd::DoorCommand::Bypass);
    std::cout << "不存在工号 '" << attacker << "' 请求旁路: "
              << (bypassed ? "通过(危险!)" : "拒绝(符合预期)") << '\n';
    std::cout << "攻击后授权表条目数: " << store.size()
              << "（仍为 3 说明没有隐式插入）\n";
    std::cout << "contains('" << attacker << "') = "
              << (store.contains(attacker) ? "true(危险!)" : "false(符合预期)")
              << "\n\n";

    // 正常运营场景。
    struct Case {
        const char*        employee;
        psd::DoorCommand   cmd;
    };
    const Case cases[] = {
        {"E1001", psd::DoorCommand::Open},
        {"E1001", psd::DoorCommand::Isolate},   // 运营等级不足
        {"E2001", psd::DoorCommand::Isolate},
        {"E2001", psd::DoorCommand::Bypass},    // 站长等级不足
        {"E9001", psd::DoorCommand::Bypass},    // 维护模式放行
    };

    for (const auto& c : cases) {
        bool ok = service.dispatch(c.employee, "PSD-01", c.cmd);
        std::cout << c.employee << " -> " << psd::toString(c.cmd)
                  << ": " << (ok ? "允许" : "拒绝") << '\n';
    }

    std::cout << "\n拒绝计数（计数器使用 operator[] 自增属合法写入）:\n";
    for (const auto& entry : service.auditLog()) {
        if (!entry.allowed) {
            auto n = service.rejections().get(entry.employee);
            std::cout << "  " << entry.employee << " 被拒绝 "
                      << n.value_or(0) << " 次: " << entry.reason << '\n';
        }
    }
    return 0;
}
