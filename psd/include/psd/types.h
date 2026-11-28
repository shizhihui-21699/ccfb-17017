#pragma once

#include <cstdint>
#include <string>

namespace psd {

// 权限等级。
//
// 安全设计要点（对应渗透报告中的“零值即最高权限”问题）：
//   1. 枚举显式指定底层类型与数值，不依赖编译器的隐式从 0 递增；
//   2. 数值 0 固定为 None —— “什么都不允许”的最低权限，任何
//      值初始化（包括容器 operator[] 隐式插入、默认构造结构体）
//      得到的零值都只会落到“无权限”，而不是维护模式最高权限；
//   3. 数值越大权限越高，最高权限 Maintainer 不再占据 0；
//   4. 查询层不直接返回这个枚举，而是返回 std::optional，
//      “查无此人”与“此人无权限”都有明确的拒绝语义。
enum class PermissionLevel : std::uint8_t {
    None       = 0,  // 最低：无任何授权（同时是零初始化的安全默认值）
    Operator   = 1,  // 运营：开门 / 关门
    Supervisor = 2,  // 值班站长：隔离
    Maintainer = 3,  // 最高：维护模式、旁路
};

// 判断 level 是否至少达到 required。None 对任何真实要求都返回 false。
bool meets(PermissionLevel level, PermissionLevel required) noexcept;

// 枚举的可读名称，用于审计日志。
const char* toString(PermissionLevel level) noexcept;

// 运营工作站可下发的站台门指令。
enum class DoorCommand : std::uint8_t {
    Open     = 0,  // 开门
    Close    = 1,  // 关门
    Isolate  = 2,  // 隔离（将单扇门切出联动控制）
    Bypass   = 3,  // 旁路（屏蔽门互锁，维护模式最高权限）
};

// 每条指令所需的最低权限等级。
PermissionLevel requiredLevel(DoorCommand cmd) noexcept;

const char* toString(DoorCommand cmd) noexcept;

using EmployeeId = std::string;

// 授权记录。默认构造时 level 为 None，而不是任何高权限——
// 即使将来有人把它放进 map 当值类型并被隐式默认构造，
// 得到的也是“无权限”的安全状态。
struct AuthRecord {
    EmployeeId      employee;
    PermissionLevel level = PermissionLevel::None;
};

}  // namespace psd
