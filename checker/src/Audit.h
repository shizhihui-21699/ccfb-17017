#pragma once

#include <clang/AST/ASTContext.h>
#include <clang/AST/Decl.h>
#include <clang/AST/Expr.h>
#include <clang/ASTMatchers/ASTMatchFinder.h>
#include <clang/Basic/SourceManager.h>

#include <set>
#include <string>
#include <vector>

namespace auth_audit {

// 一条检查发现。规则 ID：
//   auth-implicit-insertion  授权路径上的下标隐式插入（非 const operator[]）
//   auth-dependent-subscript 模板依赖上下文里无法定性的下标（需人工确认）
//   auth-zero-high-privilege 名称暗示高权限、数值却为 0 的枚举常量
//   auth-zero-enum-review    --all-zero-enums 下列出的全部零值枚举常量
struct Finding {
    std::string ruleId;
    std::string filePath;
    unsigned    line = 0;
    unsigned    column = 0;
    std::string message;
    std::string sourceLine;   // 命中处源码行（可能为空）
    bool        implicitZero = false;  // 枚举常量是否隐式取零值
};

// 命令行配置（由 main.cpp 填充后传给 AST 消费者）。
struct AuditConfig {
    std::vector<std::string> extraContainers;   // --container 追加的容器限定名
    std::vector<std::string> privilegeKeywords; // --privilege-keyword
    std::string pathFilter;                     // --path-filter 正则
    std::string suppressionMarker = "auth-audit: suppress";
    bool allZeroEnums = false;                  // --all-zero-enums
    bool json = false;                          // --json
    bool strict = false;                        // --strict
    bool noColor = false;                       // --no-color
    bool verbose = false;                       // --verbose
};

// 跨翻译单元共享的状态：ClangTool 默认单线程顺序处理，无需加锁。
class AuditState {
public:
    explicit AuditState(AuditConfig cfg) : cfg_(std::move(cfg)) {}

    const AuditConfig& config() const { return cfg_; }
    const std::vector<Finding>& findings() const { return findings_; }

    // 记录一条发现；同一 (文件,行,列,规则) 去重，模板被多次实例化时
    // 只会在模板定义处报一次。
    bool record(Finding f);

    // 已确认的隐式插入位置（不含规则维度），供依赖型下标去重使用：
    // 同一处若实例化后已被定性报告，就不再发“需人工确认”。
    void markResolvedLoc(const std::string& file, unsigned line, unsigned col);
    bool hasResolvedLoc(const std::string& file, unsigned line, unsigned col) const;

    bool isKnownContainer(llvm::StringRef qualifiedName) const;
    bool isPrivilegeName(llvm::StringRef enumeratorName) const;
    bool pathAccepted(llvm::StringRef filePath) const;

private:
    AuditConfig               cfg_;
    std::vector<Finding>      findings_;
    std::set<std::string>     seen_;
    std::set<std::string>     resolvedLocs_;
};

// ---- AST 辅助函数 ----

// 穿透模板特化拿到主模板的 CXXRecordDecl，使 std::map<int,int>
// 与 std::map<K,V> 模式都解析出同一个限定名 "std::map"。
const clang::CXXRecordDecl*
canonicalRecord(const clang::CXXRecordDecl* rd);

// 取容器记录类型的限定名（别名/using 在此被还原为真实类型）。
std::string recordQualifiedName(const clang::CXXMethodDecl* method);

// 取展开位置对应的完整源码行与行列号；失败返回空串。
std::string sourceTextAt(clang::SourceManager& sm, clang::SourceLocation loc);
std::string presumedFile(clang::SourceManager& sm, clang::SourceLocation loc);

// 该行是否带抑制注释。
bool lineSuppressed(clang::SourceManager& sm,
                    clang::SourceLocation loc,
                    const std::string& marker);

// 判断下标表达式是否处于“写入上下文”（计数累加等正常用法）。
// 自增/自减、复合赋值、普通赋值左值、对结果调用非 const 方法 -> true；
// 条件判断、传参、拷贝初始化、return 等只读位置 -> false。
bool isWriteContext(clang::ASTContext& ctx, const clang::Stmt* subscriptExpr);

}  // namespace auth_audit
