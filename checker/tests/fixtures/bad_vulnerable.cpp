// 漏洞复现夹具：期望被 auth-audit 命中。
// 1) 旧授权枚举：零值恰好在维护模式（最高权限）
// 2) std::map / std::unordered_map 下标查询导致隐式插入
// 3) 默认构造结构体值的零值提权
#include <map>
#include <string>
#include <unordered_map>

// ---- 零值即最高权限（两种枚举写法都要能抓到）----
enum LegacyPermission {
    LegacyMaintainer = 0,   // 期望: auth-zero-high-privilege
    LegacyOperator   = 1,
    LegacyNone       = 2,
};

enum class LegacyRole {
    Admin = 0,              // 期望: auth-zero-high-privilege
    Guest = 1,
};

enum ImplicitCase {
    RootPrivilege,          // 期望: auth-zero-high-privilege（隐式取零）
    RegularUser,
};

struct LegacyAuthRecord {
    std::string      employee;
    LegacyPermission level;  // 默认构造 -> 0 -> LegacyMaintainer（危险）
};

// ---- 有序映射：下标只读查询 -> 隐式插入 ----
using PermissionTable = std::map<std::string, LegacyPermission>;  // 别名隐藏

bool mayBypassOrdered(PermissionTable& table, const std::string& staffId) {
    if (table[staffId] == LegacyMaintainer) {   // 期望: auth-implicit-insertion
        return true;
    }
    LegacyPermission copy = table[staffId];     // 期望: auth-implicit-insertion
    return copy == LegacyMaintainer;
}

// ---- 无序映射同样的问题 ----
class BypassService {
public:
    bool check(const std::string& staffId) {
        return roles_[staffId] == LegacyRole::Admin;  // 期望: auth-implicit-insertion
    }
    LegacyPermission levelOf(const std::string& staffId) {
        LegacyPermission v = records_[staffId].level;  // 期望: auth-implicit-insertion
        return v;
    }
private:
    std::unordered_map<std::string, LegacyRole>       roles_;
    std::unordered_map<std::string, LegacyAuthRecord> records_;
};
