#include "Audit.h"

#include <clang/AST/RecursiveASTVisitor.h>
#include <clang/AST/Type.h>
#include <clang/ASTMatchers/ASTMatchers.h>
#include <clang/Frontend/CompilerInstance.h>
#include <clang/Frontend/FrontendAction.h>
#include <clang/Tooling/Tooling.h>

#include <string>
#include <utility>

namespace auth_audit {

using namespace clang;
using namespace clang::ast_matchers;

namespace {

// -------------------------------------------------------------------
// 匹配器回调：已定型的 operator[] 调用（含模板实例化后的调用）
// -------------------------------------------------------------------
class SubscriptCallback : public MatchFinder::MatchCallback {
public:
    explicit SubscriptCallback(AuditState* state) : state_(state) {}

    void run(const MatchFinder::MatchResult& result) override {
        const auto* call =
            result.Nodes.getNodeAs<CXXOperatorCallExpr>("call");
        if (!call) {
            return;
        }
        auto* method = dyn_cast_or_null<CXXMethodDecl>(call->getDirectCallee());
        if (!method) {
            return;
        }

        // 穿透 using/typedef/模板别名，还原真实容器记录类型。
        const std::string containerName = recordQualifiedName(method);
        if (!state_->isKnownContainer(containerName)) {
            return;  // vector/数组/自定义表等，不属于本次审计范围
        }

        // 难点二：const 成员函数（以及任何 const 对象）上选中的是
        // const 重载，标准关联容器不提供 const operator[]，因此
        // const 路径根本不可能隐式插入，必须区分对待、不得误报。
        if (method->isConst()) {
            return;
        }

        SourceManager& sm = *result.SourceManager;
        SourceLocation loc = sm.getExpansionLoc(call->getBeginLoc());
        if (loc.isInvalid() || sm.isInSystemHeader(loc)) {
            return;
        }
        const std::string file = presumedFile(sm, loc);
        if (!state_->pathAccepted(file)) {
            return;
        }
        if (lineSuppressed(sm, loc, state_->config().suppressionMarker)) {
            return;
        }

        // 难点三：计数累加等写入上下文是正常用法，排除。
        if (isWriteContext(*result.Context, call)) {
            return;
        }

        const PresumedLoc ploc = sm.getPresumedLoc(loc);
        Finding f;
        f.ruleId = "auth-implicit-insertion";
        f.filePath = file;
        f.line = ploc.getLine();
        f.column = ploc.getColumn();
        f.sourceLine = sourceTextAt(sm, loc);
        f.message =
            "对 " + containerName +
            " 调用非 const operator[] 做只读查询：键不存在时会隐式插入"
            "值初始化条目；若零值对应高权限枚举即构成提权。授权查询应"
            "改用 find()/at()（或 psd::safeGet/safeLookup）。";

        if (state_->record(std::move(f))) {
            // 保留位置记录，供未来需要“只看未定性项”的模式使用。
            state_->markResolvedLoc(file, ploc.getLine(), ploc.getColumn());
        }
    }

private:
    AuditState* state_;
};

// -------------------------------------------------------------------
// 匹配器回调：零值枚举常量
// -------------------------------------------------------------------
class EnumCallback : public MatchFinder::MatchCallback {
public:
    explicit EnumCallback(AuditState* state) : state_(state) {}

    void run(const MatchFinder::MatchResult& result) override {
        const auto* enumDecl = result.Nodes.getNodeAs<EnumDecl>("enum");
        if (!enumDecl || !enumDecl->isCompleteDefinition()) {
            return;
        }
        SourceManager& sm = *result.SourceManager;

        for (const EnumConstantDecl* e : enumDecl->enumerators()) {
            const llvm::APSInt& value = e->getInitVal();
            if (value != 0) {
                continue;
            }
            SourceLocation loc = sm.getExpansionLoc(e->getLocation());
            if (loc.isInvalid() || sm.isInSystemHeader(loc)) {
                continue;
            }
            const std::string file = presumedFile(sm, loc);
            if (!state_->pathAccepted(file)) {
                continue;
            }
            if (lineSuppressed(sm, loc, state_->config().suppressionMarker)) {
                continue;
            }
            const PresumedLoc ploc = sm.getPresumedLoc(loc);
            const bool implicit = (e->getInitExpr() == nullptr);

            const std::string name = e->getQualifiedNameAsString();
            const bool privileged = state_->isPrivilegeName(e->getName());

            if (!privileged && !state_->config().allZeroEnums) {
                continue;
            }

            Finding f;
            f.ruleId = privileged ? "auth-zero-high-privilege"
                                  : "auth-zero-enum-review";
            f.filePath = file;
            f.line = ploc.getLine();
            f.column = ploc.getColumn();
            f.sourceLine = sourceTextAt(sm, loc);
            f.implicitZero = implicit;
            if (privileged) {
                f.message =
                    "枚举常量 " + name +
                    " 的值为 0，但名称暗示高权限。任何值初始化（容器"
                    "隐式插入、默认构造结构体）都会得到该等级；零值应"
                    "保留给 None/Unknown 等最低权限。";
            } else {
                f.message = "零值枚举常量 " + name +
                            std::string(implicit ? "（隐式取零）" : "") +
                            "，请人工确认零值是否落在最低权限。";
            }
            state_->record(std::move(f));
        }
    }

private:
    AuditState* state_;
};

// -------------------------------------------------------------------
// 难点一：模板/别名隐藏真实类型。
// 未实例化的模板里，依赖名上的 operator[] 无法被定型匹配器看到，
// 用 RecursiveASTVisitor 补抓 CXXDependentScopeMemberExpr /
// UnresolvedMemberExpr 形式的下标，作为“需人工确认”的发现；
// 一旦该模板被实例化、定型匹配器已在同一拼写位置报告，则去重。
// -------------------------------------------------------------------
class DependentSubscriptVisitor
    : public RecursiveASTVisitor<DependentSubscriptVisitor> {
public:
    DependentSubscriptVisitor(ASTContext& ctx, AuditState* state)
        : ctx_(ctx), state_(state) {}

    // 只遍历模板“模式体”（RAV 默认行为）：依赖表达式只存在于模式中；
    // 实例化后的定型节点由 MatchFinder 负责，无需再遍历实例化，
    // 避免把标准库模板内部代码也扫一遍。
    bool VisitArraySubscriptExpr(ArraySubscriptExpr* e) {
        // c[key] 在未实例化模板里是类型依赖的内置下标节点；
        // 一旦能定型，关联容器会变成 CXXOperatorCallExpr，由匹配器处理。
        if (e->isTypeDependent() || e->isValueDependent()) {
            checkDependent(e, e->getBeginLoc(), /*isSubscript=*/true);
        }
        return true;
    }

    bool VisitCXXDependentScopeMemberExpr(CXXDependentScopeMemberExpr* e) {
        checkDependent(e, e->getBeginLoc(),
                       e->getMemberNameInfo().getName().getAsString() ==
                           "operator[]");
        return true;
    }

    bool VisitUnresolvedMemberExpr(UnresolvedMemberExpr* e) {
        checkDependent(e, e->getBeginLoc(),
                       e->getMemberNameInfo().getName().getAsString() ==
                           "operator[]");
        return true;
    }

private:
    void checkDependent(Expr* e, SourceLocation loc, bool isSubscript) {
        if (!isSubscript) {
            return;
        }
        // 只关心尚无法定型的依赖表达式。
        if (!e->isTypeDependent() && !e->isValueDependent()) {
            return;
        }
        SourceManager& sm = ctx_.getSourceManager();
        SourceLocation expansion = sm.getExpansionLoc(loc);
        if (expansion.isInvalid() || sm.isInSystemHeader(expansion)) {
            return;
        }
        const std::string file = presumedFile(sm, expansion);
        if (!state_->pathAccepted(file)) {
            return;
        }
        if (lineSuppressed(sm, expansion, state_->config().suppressionMarker)) {
            return;
        }
        const PresumedLoc ploc = sm.getPresumedLoc(expansion);
        // 注意：不在此按“实例化已定性”去重。模式体里的 dependent 与
        // 实例化后的定性结果是两条互补信息——前者证明模板作者在类型
        // 未知时使用了下标，后者给出真实容器的结论；同一拼写位置
        // 规则 ID 不同，AuditState 仍会按 (位置,规则) 天然去重。
        // 与定型路径一致：模板里的计数累加等写入上下文不算只读查询。
        if (isWriteContext(ctx_, e)) {
            return;
        }

        Finding f;
        f.ruleId = "auth-dependent-subscript";
        f.filePath = file;
        f.line = ploc.getLine();
        f.column = ploc.getColumn();
        f.sourceLine = sourceTextAt(sm, expansion);
        f.message =
            "模板依赖上下文中的 operator[]，真实容器类型被模板参数/"
            "类型别名隐藏，编译期无法判定是否会隐式插入。请确认容器"
            "是否为关联映射并改用 find()；实例化后本工具会按真实类型"
            "再次定性。";
        state_->record(std::move(f));
    }

    ASTContext& ctx_;
    AuditState* state_;
};

// -------------------------------------------------------------------
// AST 消费者与 FrontendAction
// -------------------------------------------------------------------
class AuditConsumer : public ASTConsumer {
public:
    AuditConsumer(ASTContext& ctx, AuditState* state)
        : state_(state), visitor_(ctx, state) {
        matcher_.addMatcher(
            cxxOperatorCallExpr(hasOverloadedOperatorName("[]")).bind("call"),
            &subscriptCb_);
        matcher_.addMatcher(enumDecl().bind("enum"), &enumCb_);
    }

    void HandleTranslationUnit(ASTContext& ctx) override {
        matcher_.matchAST(ctx);
        visitor_.TraverseDecl(ctx.getTranslationUnitDecl());
    }

private:
    AuditState*                 state_;
    MatchFinder                 matcher_;
    SubscriptCallback           subscriptCb_{state_};
    EnumCallback                enumCb_{state_};
    DependentSubscriptVisitor   visitor_;
};

class AuditAction : public ASTFrontendAction {
public:
    explicit AuditAction(AuditState* state) : state_(state) {}

    std::unique_ptr<ASTConsumer>
    CreateASTConsumer(CompilerInstance& /*ci*/, llvm::StringRef /*file*/) override {
        return std::make_unique<AuditConsumerHolder>(state_);
    }

private:
    // Holder 负责在拿到 CompilerInstance 的 ASTContext 后构造消费者。
    struct AuditConsumerHolder : public ASTConsumer {
        explicit AuditConsumerHolder(AuditState* state) : state_(state) {}
        void Initialize(ASTContext& ctx) override {
            inner_ = std::make_unique<AuditConsumer>(ctx, state_);
        }
        void HandleTranslationUnit(ASTContext& ctx) override {
            inner_->HandleTranslationUnit(ctx);
        }
        AuditState*                  state_;
        std::unique_ptr<AuditConsumer> inner_;
    };

    AuditState* state_;
};

}  // namespace

class AuditActionFactory : public tooling::FrontendActionFactory {
public:
    explicit AuditActionFactory(AuditState* state) : state_(state) {}
    std::unique_ptr<FrontendAction> create() override {
        return std::make_unique<AuditAction>(state_);
    }

private:
    AuditState* state_;
};

std::unique_ptr<tooling::FrontendActionFactory>
newAuditActionFactory(AuditState* state) {
    return std::make_unique<AuditActionFactory>(state);
}

}  // namespace auth_audit
