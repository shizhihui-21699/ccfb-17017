#include "Audit.h"

#include <clang/AST/DeclCXX.h>
#include <clang/AST/ExprCXX.h>
#include <clang/AST/ParentMapContext.h>
#include <clang/AST/Type.h>
#include <clang/Basic/LLVM.h>

#include <algorithm>
#include <cctype>
#include <regex>
#include <utility>

namespace auth_audit {

namespace {

std::string toLower(llvm::StringRef s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string locKey(llvm::StringRef file, unsigned line, unsigned col,
                   llvm::StringRef rule) {
    return (file + ":" + llvm::Twine(line) + ":" + llvm::Twine(col) + ":" +
            rule)
        .str();
}

}  // namespace

bool AuditState::record(Finding f) {
    auto key = locKey(f.filePath, f.line, f.column, f.ruleId);
    if (!seen_.insert(key).second) {
        return false;
    }
    findings_.push_back(std::move(f));
    return true;
}

void AuditState::markResolvedLoc(const std::string& file, unsigned line,
                                 unsigned col) {
    resolvedLocs_.insert(file + ":" + std::to_string(line) + ":" +
                         std::to_string(col));
}

bool AuditState::hasResolvedLoc(const std::string& file, unsigned line,
                                unsigned col) const {
    return resolvedLocs_.count(file + ":" + std::to_string(line) + ":" +
                               std::to_string(col)) != 0;
}

bool AuditState::isKnownContainer(llvm::StringRef qualifiedName) const {
    // 标准有序/无序关联容器，以及 C++23 的 flat_map。
    static const char* const kStdContainers[] = {
        "std::map",
        "std::unordered_map",
        "std::flat_map",
        "std::multimap",
        "std::unordered_multimap",
    };
    for (const char* name : kStdContainers) {
        if (qualifiedName == name) {
            return true;
        }
    }
    for (const std::string& extra : cfg_.extraContainers) {
        if (qualifiedName == extra) {
            return true;
        }
    }
    return false;
}

bool AuditState::isPrivilegeName(llvm::StringRef enumeratorName) const {
    const std::string lower = toLower(enumeratorName);
    for (const std::string& kw : cfg_.privilegeKeywords) {
        if (lower.find(toLower(kw)) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool AuditState::pathAccepted(llvm::StringRef filePath) const {
    if (cfg_.pathFilter.empty()) {
        return true;
    }
    // 工程要求异常保持开启；正则本身在命令行解析后不再变化。
    try {
        return std::regex_search(filePath.str(),
                                 std::regex(cfg_.pathFilter));
    } catch (const std::regex_error&) {
        return true;  // 正则非法时不过滤，避免静默漏报
    }
}

const clang::CXXRecordDecl*
canonicalRecord(const clang::CXXRecordDecl* rd) {
    if (!rd) {
        return nullptr;
    }
    // 类模板特化回到主模板：别名（using / typedef）与显式特化
    // 都在此被还原为同一个原始记录类型。
    if (const clang::ClassTemplateSpecializationDecl* spec =
            clang::dyn_cast<clang::ClassTemplateSpecializationDecl>(rd)) {
        if (clang::ClassTemplateDecl* tpl = spec->getSpecializedTemplate()) {
            return tpl->getTemplatedDecl();
        }
    }
    return rd->getCanonicalDecl();
}

std::string recordQualifiedName(const clang::CXXMethodDecl* method) {
    if (!method) {
        return {};
    }
    const clang::CXXRecordDecl* rd =
        canonicalRecord(method->getParent());
    if (!rd) {
        return {};
    }
    return rd->getQualifiedNameAsString();
}

std::string presumedFile(clang::SourceManager& sm,
                         clang::SourceLocation loc) {
    const clang::SourceLocation expansion = sm.getExpansionLoc(loc);
    // LLVM 23 的 getFileEntryRefForID 返回 CustomizableOptional<FileEntryRef>。
    if (auto entry = sm.getFileEntryRefForID(sm.getFileID(expansion))) {
        return entry->getName().str();
    }
    const clang::PresumedLoc presumed = sm.getPresumedLoc(expansion);
    return presumed.getFilename() ? std::string(presumed.getFilename())
                                  : std::string();
}

std::string sourceTextAt(clang::SourceManager& sm,
                         clang::SourceLocation loc) {
    const clang::SourceLocation expansion = sm.getExpansionLoc(loc);
    if (expansion.isInvalid()) {
        return {};
    }
    bool invalid = false;
    const char* buf = sm.getBufferData(sm.getFileID(expansion), &invalid).data();
    if (invalid || !buf) {
        return {};
    }
    const unsigned offset = sm.getFileOffset(expansion);
    const char* begin = buf + offset;
    const char* lineStart = begin;
    while (lineStart > buf && *(lineStart - 1) != '\n') {
        --lineStart;
    }
    const char* lineEnd = begin;
    while (*lineEnd != '\0' && *lineEnd != '\n') {
        ++lineEnd;
    }
    return std::string(lineStart, static_cast<std::size_t>(lineEnd - lineStart));
}

bool lineSuppressed(clang::SourceManager& sm, clang::SourceLocation loc,
                    const std::string& marker) {
    const std::string line = sourceTextAt(sm, loc);
    if (line.empty()) {
        return false;
    }
    return toLower(line).find(toLower(marker)) != std::string::npos;
}

// ---- 写入上下文识别 ----
//
// 从下标节点沿父链向上看，直到碰到函数边界。关键是先处理“整条赋值
// 表达式”再处理普通赋值的左值判断，避免把 RHS 上的下标误判为写入。
bool isWriteContext(clang::ASTContext& ctx, const clang::Stmt* subscriptExpr) {
    const clang::Stmt* child = subscriptExpr;
    const clang::Stmt* node = subscriptExpr;

    for (int depth = 0; depth < 12; ++depth) {
        const auto& parents = ctx.getParents(*node);
        if (parents.empty()) {
            return false;
        }
        const clang::Stmt* parent = parents.begin()->get<clang::Stmt>();
        if (!parent) {
            // 父节点是声明/初始化器等非语句节点：默认按只读处理。
            return false;
        }

        // 自增/自减（内置或重载）作用于下标结果：counts[id]++
        if (clang::isa<clang::UnaryOperator>(parent)) {
            const auto* unary = clang::cast<clang::UnaryOperator>(parent);
            const clang::UnaryOperatorKind op = unary->getOpcode();
            if (op == clang::UO_PreInc || op == clang::UO_PreDec ||
                op == clang::UO_PostInc || op == clang::UO_PostDec) {
                return true;
            }
        }

        // 复合赋值（含重载）：counts[id] += 1
        if (clang::isa<clang::CompoundAssignOperator>(parent)) {
            return true;
        }

        // CallOperator：可能是 ++map[k] 的重载调用，也可能是
        // map[k].push_back(...) / map[k].mutate()。
        if (const auto* call = clang::dyn_cast<clang::CXXOperatorCallExpr>(parent)) {
            const clang::OverloadedOperatorKind kind = call->getOperator();
            if (kind == clang::OO_PlusPlus || kind == clang::OO_MinusMinus) {
                return true;
            }
            // 重载的复合赋值枚举区间为 PlusEqual..GreaterGreaterEqual。
            if (kind >= clang::OO_PlusEqual &&
                kind <= clang::OO_GreaterGreaterEqual) {
                return true;
            }
        }
        if (const auto* memberCall =
                clang::dyn_cast<clang::CXXMemberCallExpr>(parent)) {
            // 对下标结果调用非 const 成员函数 = 写入容器元素。
            if (const clang::CXXMethodDecl* md = memberCall->getMethodDecl()) {
                if (!md->isConst()) {
                    return true;
                }
            }
        }

        // 普通赋值只在 LHS 上算写入；RHS 上的下标仍是只读查询。
        if (const auto* assign = clang::dyn_cast<clang::BinaryOperator>(parent)) {
            if (assign->isAssignmentOp() &&
                !clang::isa<clang::CompoundAssignOperator>(assign)) {
                return assign->getLHS() == child;
            }
        }
        if (const auto* opCall =
                clang::dyn_cast<clang::CXXOperatorCallExpr>(parent)) {
            if (opCall->getOperator() == clang::OO_Equal &&
                opCall->getNumArgs() >= 2 && opCall->getArg(0) == child) {
                return true;
            }
        }

        // 控制流语句终止：条件位置上的下标一定是只读查询。
        if (clang::isa<clang::IfStmt>(parent) ||
            clang::isa<clang::WhileStmt>(parent) ||
            clang::isa<clang::ForStmt>(parent) ||
            clang::isa<clang::DoStmt>(parent) ||
            clang::isa<clang::ReturnStmt>(parent) ||
            clang::isa<clang::SwitchStmt>(parent)) {
            return false;
        }

        child = node;
        node = parent;
    }
    return false;
}

}  // namespace auth_audit
