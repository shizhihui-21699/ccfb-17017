#include "psd/types.h"

namespace psd {

bool meets(PermissionLevel level, PermissionLevel required) noexcept {
    if (required == PermissionLevel::None) {
        // 没有真实权限要求的操作，None 也可执行。
        return true;
    }
    return static_cast<std::underlying_type_t<PermissionLevel>>(level) >=
           static_cast<std::underlying_type_t<PermissionLevel>>(required);
}

const char* toString(PermissionLevel level) noexcept {
    switch (level) {
        case PermissionLevel::None:       return "None";
        case PermissionLevel::Operator:   return "Operator";
        case PermissionLevel::Supervisor: return "Supervisor";
        case PermissionLevel::Maintainer: return "Maintainer";
    }
    return "Unknown";
}

PermissionLevel requiredLevel(DoorCommand cmd) noexcept {
    switch (cmd) {
        case DoorCommand::Open:
        case DoorCommand::Close:
            return PermissionLevel::Operator;
        case DoorCommand::Isolate:
            return PermissionLevel::Supervisor;
        case DoorCommand::Bypass:
            return PermissionLevel::Maintainer;
    }
    // 未知指令按最高要求处理，默认拒绝。
    return PermissionLevel::Maintainer;
}

const char* toString(DoorCommand cmd) noexcept {
    switch (cmd) {
        case DoorCommand::Open:    return "Open";
        case DoorCommand::Close:   return "Close";
        case DoorCommand::Isolate: return "Isolate";
        case DoorCommand::Bypass:  return "Bypass";
    }
    return "Unknown";
}

}  // namespace psd
