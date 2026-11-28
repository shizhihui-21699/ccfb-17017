#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

#include "psd/safe_map.h"
#include "psd/types.h"

namespace psd {

// 授权表：工号 -> 权限等级。
//
// 按需求保留标准库有序映射 std::map（工号按字典序存储，便于运营
// 按区间巡检与导出），但对外只暴露“显式写入、只读查询”两类接口，
// 从类型层面封死 operator[] 隐式插入这条路径：
//
//   * 所有查询走 find()（见 safe_map.h），查无此人返回 nullopt，
//     授权表大小与内容都不发生变化；
//   * 写入只有 grant/revoke 两个显式命名的接口，授权变更意图清晰，
//     且全部进入审计日志；
//   * 类内不再存在任何可被误当成“查询”的下标调用。
class PermissionStore {
public:
    using Table = std::map<EmployeeId, PermissionLevel>;
    using const_iterator = Table::const_iterator;

    PermissionStore() = default;

    // 显式授权/调级。level == None 时等价于撤销。
    void grant(const EmployeeId& employee, PermissionLevel level);

    // 显式撤销：键不存在时为空操作，绝不隐式插入。
    void revoke(const EmployeeId& employee);

    // ---- 查询接口（全部为 const，全部基于 find()）----

    // 查无此人 -> std::nullopt；查到 -> 返回其权限等级（可能是 None）。
    std::optional<PermissionLevel> levelOf(const EmployeeId& employee) const;

    // 授权判定：查无此人、记录为 None、或等级不足，一律拒绝。
    // 这是 DoorControlService 唯一应使用的授权入口。
    bool isAuthorized(const EmployeeId& employee, DoorCommand cmd) const;

    bool empty() const noexcept { return table_.empty(); }
    std::size_t size() const noexcept { return table_.size(); }
    bool contains(const EmployeeId& employee) const {
        return safeContains(table_, employee);
    }

    const_iterator begin() const noexcept { return table_.begin(); }
    const_iterator end() const noexcept { return table_.end(); }

private:
    Table table_;
};

}  // namespace psd
