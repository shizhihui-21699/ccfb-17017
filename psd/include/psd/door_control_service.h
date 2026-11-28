#pragma once

#include <cstddef>
#include <string>
#include <unordered_map>
#include <vector>

#include "psd/permission_store.h"

namespace psd {

// 一条审计记录：谁、在什么时间序号、对哪扇门下了什么指令、结果如何。
struct AuditEntry {
    EmployeeId  employee;
    std::string doorId;
    DoorCommand command;
    bool        allowed;
    std::string reason;
};

// 按工号统计被拒绝的次数。这是“正常计数累加”场景：
// 内部使用 operator[] 做自增是合法且惯常的，但它属于写入上下文
// （lvalue 上的 ++ / =），与授权路径上的只读下标查询有本质区别，
// 静态检查工具必须能区分二者，不得误报。
class RejectionCounters {
public:
    std::size_t& counterFor(const EmployeeId& employee) {
        // 写入上下文：不存在就插入 0 再自增，语义上正是计数器想要的。
        return ++counters_[employee];
    }

    std::optional<std::size_t> get(const EmployeeId& employee) const {
        // 只读查询：const 对象上 operator[] 无法通过编译，
        // 这里老老实实走 find()，查无此人返回 nullopt。
        return safeGet(counters_, employee);
    }

    std::size_t distinctEmployees() const noexcept { return counters_.size(); }

private:
    std::unordered_map<EmployeeId, std::size_t> counters_;
};

// 站台门控制服务：接收运营工作站下发的开门/隔离/旁路指令，
// 在执行前完成授权校验。
class DoorControlService {
public:
    explicit DoorControlService(const PermissionStore& store) : store_(store) {}

    // 下发指令。返回 true 表示授权通过并“执行”（本实现只记录），
    // false 表示拒绝。任何拒绝都不会改变授权表，只会增加拒绝计数。
    bool dispatch(const EmployeeId& employee,
                  const std::string& doorId,
                  DoorCommand cmd);

    const std::vector<AuditEntry>& auditLog() const noexcept { return auditLog_; }
    const RejectionCounters& rejections() const noexcept { return rejections_; }

private:
    const PermissionStore& store_;
    std::vector<AuditEntry> auditLog_;
    RejectionCounters       rejections_;
};

}  // namespace psd
