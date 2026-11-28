// 权限查询层单元测试（零外部依赖的微型断言框架）。
// 重点回归渗透事故：不存在的工号不得提权、不得在表中留下任何条目。

#include <cstdio>
#include <cstdlib>
#include <string>

#include "psd/door_control_service.h"
#include "psd/safe_map.h"

namespace {

int g_failed = 0;
int g_passed = 0;

void check(bool cond, const char* expr, const char* file, int line) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, expr);
    }
}

}  // namespace

#define CHECK(cond) check((cond), #cond, __FILE__, __LINE__)

int main() {
    using namespace psd;

    // ---- 1. 枚举零值必须是最低权限 None，而不是维护模式 ----
    CHECK(static_cast<int>(PermissionLevel::None) == 0);
    CHECK(static_cast<int>(PermissionLevel::Maintainer) == 3);
    CHECK(!meets(PermissionLevel::None, PermissionLevel::Operator));
    CHECK(meets(PermissionLevel::Maintainer, PermissionLevel::Operator));
    CHECK(meets(PermissionLevel::Supervisor, PermissionLevel::Supervisor));

    // 默认构造的 AuthRecord 必须是无权限的安全状态。
    AuthRecord defaultRecord{};
    CHECK(defaultRecord.level == PermissionLevel::None);

    // ---- 2. 基本授权与显式写入 ----
    PermissionStore store;
    store.grant("E1001", PermissionLevel::Operator);
    store.grant("E2001", PermissionLevel::Supervisor);
    store.grant("E9001", PermissionLevel::Maintainer);
    CHECK(store.size() == 3);

    // ---- 3. 核心回归：不存在工号查询不插入、不提权 ----
    const std::size_t sizeBefore = store.size();
    auto lookedUp = store.levelOf("GHOST-9999");
    CHECK(!lookedUp.has_value());
    CHECK(store.size() == sizeBefore);          // 表大小不变
    CHECK(!store.contains("GHOST-9999"));       // 表里没有这个键

    // 再查一次，结果一致（旧实现第二次查询会读到已“沉淀”的提权条目）。
    CHECK(!store.levelOf("GHOST-9999").has_value());
    CHECK(store.size() == sizeBefore);

    // ---- 4. 旁路指令只能由维护模式执行 ----
    CHECK(store.isAuthorized("E9001", DoorCommand::Bypass));
    CHECK(!store.isAuthorized("E2001", DoorCommand::Bypass));
    CHECK(!store.isAuthorized("E1001", DoorCommand::Bypass));
    CHECK(!store.isAuthorized("GHOST-9999", DoorCommand::Bypass));

    // 开门/隔离的分级。
    CHECK(store.isAuthorized("E1001", DoorCommand::Open));
    CHECK(!store.isAuthorized("E1001", DoorCommand::Isolate));
    CHECK(store.isAuthorized("E2001", DoorCommand::Isolate));

    // ---- 5. 服务层：攻击尝试被拒绝且不污染授权表 ----
    DoorControlService service(store);
    CHECK(!service.dispatch("GHOST-9999", "PSD-07", DoorCommand::Bypass));
    CHECK(store.size() == 3);
    CHECK(!store.contains("GHOST-9999"));
    CHECK(service.dispatch("E9001", "PSD-07", DoorCommand::Bypass));

    // ---- 6. revoke / grant(None) 不产生新条目 ----
    store.revoke("NOBODY");
    CHECK(store.size() == 3);
    store.grant("E1001", PermissionLevel::None);
    CHECK(!store.contains("E1001"));
    CHECK(store.size() == 2);

    // ---- 7. safe_map 工具对 map / unordered_map 都零插入 ----
    {
        std::map<std::string, int> ordered{{"a", 1}};
        CHECK(safeGet(ordered, std::string("missing")) == std::nullopt);
        CHECK(safeLookup(ordered, std::string("missing")) == nullptr);
        CHECK(safeContains(ordered, std::string("a")));
        CHECK(ordered.size() == 1);

        std::unordered_map<std::string, int> hashed{{"a", 1}};
        CHECK(safeGet(hashed, std::string("missing")) == std::nullopt);
        *safeLookup(hashed, std::string("a")) = 42;   // 已有键可经指针修改
        CHECK(hashed["a"] == 42);
        CHECK(hashed.size() == 1);

        // const 容器上拿到的是 const 指针，语义保持 const 性。
        const auto& constHashed = hashed;
        const int* p = safeLookup(constHashed, std::string("a"));
        CHECK(p != nullptr && *p == 42);
    }

    // ---- 8. 拒绝计数器：operator[] 自增的合法计数场景 ----
    {
        RejectionCounters counters;
        CHECK(counters.get("x") == std::nullopt);
        counters.counterFor("x");   // 内部完成自增：0 -> 1
        counters.counterFor("x");   // 1 -> 2
        counters.counterFor("y");   // 0 -> 1
        CHECK(counters.get("x").value_or(0) == 2);
        CHECK(counters.get("y").value_or(0) == 1);
        CHECK(counters.distinctEmployees() == 2);
    }

    std::printf("\n%d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
