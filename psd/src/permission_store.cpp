#include "psd/permission_store.h"

#include <utility>

namespace psd {

void PermissionStore::grant(const EmployeeId& employee, PermissionLevel level) {
    if (level == PermissionLevel::None) {
        // 授予“无权限”等价于撤销，避免在表里留下误导性的 None 条目。
        table_.erase(employee);
        return;
    }
    // 显式写入：这里使用 insert_or_assign 是有意的，授权变更必须
    // 经过这个具名接口；查询路径上不存在任何下标访问。
    table_.insert_or_assign(employee, level);
}

void PermissionStore::revoke(const EmployeeId& employee) {
    table_.erase(employee);
}

std::optional<PermissionLevel>
PermissionStore::levelOf(const EmployeeId& employee) const {
    // 核心修复点：const 有序映射 + find()，查无此人返回 nullopt，
    // 不插入、不改大小、不产生零值默认条目。
    return safeGet(table_, employee);
}

bool PermissionStore::isAuthorized(const EmployeeId& employee,
                                   DoorCommand cmd) const {
    const auto level = levelOf(employee);
    if (!level.has_value()) {
        // 查无此人：显式拒绝（旧实现会在此处被隐式提权）。
        return false;
    }
    return meets(*level, requiredLevel(cmd));
}

}  // namespace psd
