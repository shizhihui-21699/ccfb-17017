# 站台门权限查询层与 auth-audit 授权审计工具

城市轨道交通站台门（PSD）控制服务的授权子系统。包含两部分：

1. **重写后的 C++17 权限查询层**（`psd/`）——根除“下标查表隐式插入 +
   零值即最高权限”导致的越权旁路；
2. **基于 Clang LibTooling 的静态检查工具 `auth-audit`**（`checker/`）
   ——在授权路径上自动发现同类缺陷，并能穿透类型别名与模板。

## 一、事故根因复盘

渗透测试发现：输入一个**不存在的工号**即可执行旁路（bypass）。两个缺陷
叠加形成了提权链：

1. **下标运算符隐式插入**。校验代码用 `operator[]` 查权限表：
   ```cpp
   if (permissions[staffId] == PermissionLevel::Maintainer) { ... }
   ```
   `std::map::operator[]` 在键不存在时会**插入一个值初始化条目**并返回其
   引用。攻击工号第一次查询就在表里“沉淀”下来，之后永久存在。
2. **零值恰好是最高权限**。旧枚举让维护模式（`Maintainer`）取值为 0，
   而值初始化的整数就是 0。新插入条目的权限因此直接等于最高权限。
   默认构造的结构体值（成员未显式初始化）有同样的零值问题。

`std::unordered_map` 行为一致，问题同样存在。

## 二、权限查询层的修复设计

| 旧设计 | 新实现 | 文件 |
| --- | --- | --- |
| 枚举 0 = 维护模式最高权限 | 枚举 0 = `None` 最低权限，显式指定底层类型与数值，权限随数值递增 | `psd/include/psd/types.h` |
| `operator[]` 查表，缺失即插入 | 所有查询走 `find()`，缺失返回 `std::nullopt`，容器状态不变 | `psd/include/psd/safe_map.h` |
| 裸 `std::map` 暴露可变下标 | `PermissionStore` 只暴露 `grant/revoke` 显式写入与 const 查询，类型层面封死下标 | `psd/include/psd/permission_store.h` |
| 默认构造结构体可能是高权限 | `AuthRecord::level` 带类内默认初始化 `= PermissionLevel::None` | `psd/include/psd/types.h` |
| 授权判定散落 | 统一入口 `PermissionStore::isAuthorized`，查无此人/等级不足一律拒绝 | `psd/src/permission_store.cpp` |

`safe_map.h` 提供三个泛型工具，对有序/无序映射、const/非 const 容器统一
适用，且只调用 `find()/end()`：

- `safeGet(map, key)` → `std::optional<mapped_type>`
- `safeLookup(map, key)` → 保持容器 const 性的指针，缺失为 `nullptr`
- `safeContains(map, key)` → `bool`

注意 `RejectionCounters`（拒绝计数器）**仍然使用 `operator[]` 自增**——
计数器不存在时插入 0 再加 1 正是预期语义。区分“只读查询”和“写入累加”
是静态检查工具必须处理好的边界。

## 三、auth-audit 检查工具

### 检查规则

| 规则 ID | 含义 |
| --- | --- |
| `auth-implicit-insertion` | 授权路径上对关联容器（map/unordered_map/flat_map…）调用**非 const `operator[]`** 且处于只读上下文，键缺失会隐式插入 |
| `auth-dependent-subscript` | 未实例化模板中的依赖型下标，真实容器被模板参数/别名隐藏，编译期无法定性，需人工确认 |
| `auth-zero-high-privilege` | 名称暗示高权限（maintainer/admin/root/bypass…）的枚举常量取值为 0（含隐式取零） |
| `auth-zero-enum-review` | `--all-zero-enums` 下列出的**全部**零值枚举常量，供人工复核 |

### 三个难点的处理

1. **模板与类型别名隐藏真实容器类型**
   - 定型路径：AST 匹配器命中 `CXXOperatorCallExpr` 后，经
     `getDirectCallee()` 取到 `CXXMethodDecl`，再用
     `ClassTemplateSpecializationDecl::getSpecializedTemplate()`
     穿透特化与 `using/typedef`，还原出 `std::map` 这样的真实限定名；
   - 模板模式路径：未实例化的 `c[key]` 在 Clang AST 中是**类型依赖的
     `ArraySubscriptExpr`**（不是成员表达式），由
     `RecursiveASTVisitor` 补抓；实例化后匹配器再按真实类型给出定性
     结论，两条信息互补、规则 ID 不同，会分别保留。

2. **const 成员函数区分对待**
   标准关联容器只提供非 const 的 `operator[]`，const 对象上选中的是
   const 重载（或根本无法编译）。工具检查
   `CXXMethodDecl::isConst()`，const 重载直接放行，因此 const 查询
   函数与自定义只读容器的 const `operator[]` 不会误报。

3. **计数累加不误报**
   `isWriteContext()` 沿父节点链识别写入位置：前置/后置自增自减、
   复合赋值（`+=` 等，含重载形式）、普通赋值的 LHS（RHS 仍按只读
   处理）、对下标结果调用非 const 成员函数（如 `m[k].push_back()`）。
   `if`/`while`/`return` 等条件位置一律视为只读查询。

### 用法

```bash
# 直接扫描（无需编译数据库，自动补 -std=c++17 与资源目录）
auth-audit src/auth.cpp

# 多个文件 + 编译数据库（自动发现 compile_commands.json）
auth-audit -p build/compile_commands.json src/a.cpp src/b.cpp

# JSONL 输出便于 CI 解析；有发现时退出码为 1
auth-audit --json --strict src/

# 审计公司自定义容器、调整高权限关键字、只看授权目录
auth-audit --container=company::AuthMap \
           --privilege-keyword=maintainer --privilege-keyword=bypass \
           --path-filter 'src/auth/.*\.cpp' src/

# 列出所有零值枚举做人工复核
auth-audit --all-zero-enums src/
```

行内抑制：在命中行写注释 `// auth-audit: suppress`。

### 测试夹具

`checker/tests/fixtures/` 下四个文件构成正反对照：

- `bad_vulnerable.cpp`：漏洞复现，期望 3 条零值高权限 + 4 条隐式插入；
- `good_safe.cpp`：find/at、const 重载、vector 下标，期望零发现；
- `alias_template.cpp`：using/typedef/模板别名穿透与依赖型下标；
- `counters.cpp`：各类计数累加写法，期望零发现（防误报回归）。

## 四、构建与测试

```bash
# 一键构建（自动定位 Homebrew LLVM；无 LLVM 时只构建业务层）
./scripts/build.sh

# 单元测试（38 项，含攻击回归）
ctest --test-dir build --output-on-failure

# 检查工具端到端测试
python3 -I checker/tests/run_tests.py

# 攻击场景演示
./build/psd/psd_demo
```

环境要求：C++17 编译器；构建检查工具需要 LLVM/Clang 的 CMake 包
（本机已验证 Homebrew LLVM 23 + Apple Clang 21）。

## 五、目录结构

```
psd/
  include/psd/
    types.h                 权限/指令枚举（零值=最低权限）、AuthRecord
    safe_map.h              find() 实现的零插入查询工具
    permission_store.h      授权表：显式写入 + const 查询
    door_control_service.h  指令下发、审计、拒绝计数器
  src/                      实现
  tests/test_permission.cpp 单元测试
checker/
  src/
    Audit.h / Audit.cpp     配置、容器识别、写入上下文判定
    Consumer.cpp            AST 匹配器 + 依赖型模板访问器
    main.cpp                命令行、参数调整、文本/JSON 渲染
  tests/fixtures/           正反对照夹具
  tests/run_tests.py        端到端测试驱动
scripts/build.sh            一键构建
```
