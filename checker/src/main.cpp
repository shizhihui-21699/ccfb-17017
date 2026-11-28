#include "Audit.h"

#include <clang/Tooling/ArgumentsAdjusters.h>
#include <clang/Tooling/CommonOptionsParser.h>
#include <clang/Tooling/Tooling.h>
#include <llvm/ADT/StringRef.h>
#include <llvm/Support/CommandLine.h>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/InitLLVM.h>
#include <llvm/Support/Path.h>
#include <llvm/Support/WithColor.h>
#include <llvm/Support/raw_ostream.h>

#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

namespace auth_audit {
std::unique_ptr<clang::tooling::FrontendActionFactory>
newAuditActionFactory(AuditState* state);
}

namespace {

// 在若干候选根目录下找 lib/clang/<version>，返回资源目录；找不到返回空。
std::string findResourceDir(const std::string& exePath) {
    llvm::SmallString<256> beside(llvm::sys::path::parent_path(exePath));
    llvm::sys::path::remove_filename(beside);  // 去掉 bin
    llvm::sys::path::append(beside, "lib", "clang");

    llvm::SmallString<256> builtin(AUTH_AUDIT_LLVM_LIBDIR);
    llvm::sys::path::append(builtin, "clang");

    const llvm::SmallVector<llvm::StringRef, 4> roots = {
        beside, builtin, "/opt/homebrew/opt/llvm/lib/clang",
        "/usr/local/opt/llvm/lib/clang",
        "/usr/lib/llvm-defaults/lib/clang"};

    for (llvm::StringRef root : roots) {
        bool isDir = false;
        if (llvm::sys::fs::is_directory(root, isDir) || !isDir) {
            continue;
        }
        std::error_code ec;
        for (llvm::sys::fs::directory_iterator it(root, ec), end;
             !ec && it != end; it.increment(ec)) {
            if (it->type() == llvm::sys::fs::file_type::directory_file) {
                return it->path();
            }
        }
    }
    return {};
}

// 构造默认编译参数调整器：
//   * -std=c++17：未提供编译数据库时的默认方言；
//   * -resource-dir：Homebrew 的 clang 不会自动找到自带内置头
//     （stdarg.h 等），依次尝试安装布局、编译期 LLVM 前缀与常见路径；
//   * -Wno-everything -ferror-limit=0：夹具里的业务告警/错误不刷屏
//     （诊断不影响 AST 匹配，分析仍尽力进行）。
clang::tooling::ArgumentsAdjuster
makeDefaultArgumentAdjuster(int argc, const char** argv) {
    std::vector<std::string> extra;
    bool hasStd = false;
    bool hasResourceDir = false;
    for (int i = 1; i < argc; ++i) {
        const llvm::StringRef arg(argv[i]);
        if (arg.starts_with("-std=") || arg.contains("std=c++") ||
            arg.contains("std=gnu++")) {
            hasStd = true;
        }
        if (arg == "-resource-dir" || arg.starts_with("-resource-dir=")) {
            hasResourceDir = true;
        }
    }
    if (!hasStd) {
        extra.push_back("-std=c++17");
    }
    if (!hasResourceDir) {
        const std::string exe = llvm::sys::fs::getMainExecutable(
            argv[0], reinterpret_cast<void*>(&makeDefaultArgumentAdjuster));
        if (const std::string resource = findResourceDir(exe);
            !resource.empty()) {
            extra.push_back("-resource-dir");
            extra.push_back(resource);
        }
    }
    extra.push_back("-Wno-everything");
    extra.push_back("-ferror-limit=0");

    return clang::tooling::getInsertArgumentAdjuster(
        extra, clang::tooling::ArgumentInsertPosition::END);
}

static llvm::cl::OptionCategory g_cat("auth-audit 选项");

static llvm::cl::list<std::string> g_extraContainers(
    "container",
    llvm::cl::desc("追加审计的关联容器限定名（可重复），例如 "
                   "company::AuthMap；默认覆盖 std::map/std::unordered_map/"
                   "std::flat_map 等"),
    llvm::cl::cat(g_cat));

static llvm::cl::list<std::string> g_privilegeKeywords(
    "privilege-keyword",
    llvm::cl::desc("判定“高权限枚举”的名称关键字（可重复，子串、忽略"
                   "大小写）；默认 maintainer/admin/root/supervisor/"
                   "bypass/high/max/elevated/privileged"),
    llvm::cl::cat(g_cat));

static llvm::cl::opt<std::string> g_pathFilter(
    "path-filter",
    llvm::cl::desc("只审计路径匹配该正则的源文件"),
    llvm::cl::cat(g_cat));

static llvm::cl::opt<bool> g_allZeroEnums(
    "all-zero-enums",
    llvm::cl::desc("列出全部零值枚举常量（含名称不像高权限的），供人工"
                   "复核，规则名 auth-zero-enum-review"),
    llvm::cl::cat(g_cat));

static llvm::cl::opt<bool> g_json(
    "json", llvm::cl::desc("以 JSONL 输出，每行一条发现，便于 CI 解析"),
    llvm::cl::cat(g_cat));

static llvm::cl::opt<bool> g_strict(
    "strict",
    llvm::cl::desc("存在发现时以退出码 1 结束（默认仅报告，退出码 0）"),
    llvm::cl::cat(g_cat));

static llvm::cl::opt<bool> g_noColor(
    "no-color", llvm::cl::desc("关闭彩色输出"), llvm::cl::cat(g_cat));

static llvm::cl::opt<bool> g_verbose(
    "verbose", llvm::cl::desc("输出诊断细节"), llvm::cl::cat(g_cat));

std::string jsonEscape(llvm::StringRef s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

void printJson(const auth_audit::Finding& f) {
    llvm::outs() << "{\"rule\":\"" << f.ruleId
                 << "\",\"file\":\"" << jsonEscape(f.filePath)
                 << "\",\"line\":" << f.line
                 << ",\"column\":" << f.column
                 << ",\"implicitZero\":" << (f.implicitZero ? "true" : "false")
                 << ",\"message\":\"" << jsonEscape(f.message) << "\"";
    if (!f.sourceLine.empty()) {
        llvm::outs() << ",\"source\":\"" << jsonEscape(f.sourceLine) << "\"";
    }
    llvm::outs() << "}\n";
}

void printText(const auth_audit::Finding& f, bool useColor) {
    const llvm::ColorMode mode = useColor ? llvm::ColorMode::Enable
                                          : llvm::ColorMode::Disable;
    llvm::WithColor(llvm::outs(), llvm::HighlightColor::Warning, mode)
        << f.filePath << ':' << f.line << ':' << f.column << ": ";
    llvm::WithColor(llvm::outs(), llvm::HighlightColor::Error, mode)
        << "warning: ";
    llvm::outs() << "[" << f.ruleId << "] " << f.message << '\n';
    if (!f.sourceLine.empty()) {
        std::string trimmed = f.sourceLine;
        const std::size_t first = trimmed.find_first_not_of(" \t");
        if (first != std::string::npos) {
            trimmed.erase(0, first);
        }
        llvm::outs() << "  | " << trimmed << '\n';
        if (f.column > 0) {
            const std::size_t indent =
                (first == std::string::npos ? 0 : first);
            llvm::outs() << "  | " << std::string(indent, ' ')
                         << std::string(f.column - 1 - indent > 0
                                            ? f.column - 1 - indent
                                            : 0,
                                        ' ')
                         << '^' << '\n';
        }
    }
}

}  // namespace

int main(int argc, const char** argv) {
    llvm::InitLLVM guard(argc, argv);

    auto expectedParser =
        clang::tooling::CommonOptionsParser::create(argc, argv, g_cat);
    if (!expectedParser) {
        llvm::WithColor::error() << llvm::toString(expectedParser.takeError());
        return 2;
    }
    clang::tooling::CommonOptionsParser& options = *expectedParser;

    auth_audit::AuditConfig cfg;
    cfg.extraContainers.assign(g_extraContainers.begin(),
                               g_extraContainers.end());
    cfg.privilegeKeywords.assign(g_privilegeKeywords.begin(),
                                 g_privilegeKeywords.end());
    if (cfg.privilegeKeywords.empty()) {
        cfg.privilegeKeywords = {
            "maintainer", "admin",   "root",       "supervisor",
            "bypass",     "high",    "max",        "elevated",
            "privileged",
        };
    }
    cfg.pathFilter   = g_pathFilter.getValue();
    cfg.allZeroEnums = g_allZeroEnums.getValue();
    cfg.json         = g_json.getValue();
    cfg.strict       = g_strict.getValue();
    cfg.noColor      = g_noColor.getValue();
    cfg.verbose      = g_verbose.getValue();

    auth_audit::AuditState state(cfg);
    clang::tooling::ClangTool tool(options.getCompilations(),
                                   options.getSourcePathList());
    // 无编译数据库时也能开箱即用：默认方言、资源目录与诊断抑制。
    tool.appendArgumentsAdjuster(makeDefaultArgumentAdjuster(argc, argv));
    // 夹具可能故意不完整；抑制前端报错刷屏，AST 分析仍尽力进行。
    tool.setPrintErrorMessage(false);

    const int runResult =
        tool.run(auth_audit::newAuditActionFactory(&state).get());
    if (cfg.verbose && runResult != 0) {
        llvm::errs() << "note: 部分源文件存在编译错误，已尽力分析\n";
    }

    const bool useColor = !cfg.noColor && llvm::outs().is_displayed();
    for (const auth_audit::Finding& f : state.findings()) {
        if (cfg.json) {
            printJson(f);
        } else {
            printText(f, useColor);
        }
    }

    const std::size_t n = state.findings().size();
    if (cfg.json) {
        llvm::outs() << "{\"summary\":{\"findings\":" << n << "}}\n";
    } else {
        llvm::WithColor(llvm::errs(),
                        n == 0 ? llvm::HighlightColor::Remark
                               : llvm::HighlightColor::Warning,
                        useColor ? llvm::ColorMode::Enable
                                 : llvm::ColorMode::Disable)
            << "auth-audit: 共 " << n << " 条发现\n";
    }
    if (n > 0 && cfg.strict) {
        return 1;
    }
    return 0;
}
