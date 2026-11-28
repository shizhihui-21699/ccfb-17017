#include "psd/door_control_service.h"

#include <utility>

namespace psd {

bool DoorControlService::dispatch(const EmployeeId& employee,
                                  const std::string& doorId,
                                  DoorCommand cmd) {
    const PermissionLevel required = requiredLevel(cmd);
    const auto level = store_.levelOf(employee);

    bool allowed = false;
    std::string reason;
    if (!level.has_value()) {
        reason = "unknown employee id; implicit insertion is not allowed";
    } else if (!meets(*level, required)) {
        reason = "permission level " + std::string(toString(*level)) +
                 " below required " + toString(required);
    } else {
        allowed = true;
        reason = "authorized";
        // 真实系统在此驱动门控单元；此处仅落审计记录。
    }

    auditLog_.push_back(AuditEntry{employee, doorId, cmd, allowed,
                                   std::move(reason)});
    if (!allowed) {
        rejections_.counterFor(employee);
    }
    return allowed;
}

}  // namespace psd
