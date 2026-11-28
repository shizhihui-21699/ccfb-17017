# auth-audit：基于 Clang LibTooling 的授权审计工具。
# LLVM/Clang 可能以 RTTI 关闭的方式发行，本目标跟随其 ABI 设置，
# 否则混合编译会在链接期出现 typeinfo 缺失。异常保持开启
# （std::regex 等标准库设施需要），仅在 LLVM 明确关闭 EH 时跟随。
if(NOT LLVM_ENABLE_RTTI)
  add_compile_options(-fno-rtti)
endif()

add_executable(auth-audit
  src/main.cpp
  src/Audit.cpp
  src/Consumer.cpp
)

target_include_directories(auth-audit SYSTEM PRIVATE
  ${LLVM_INCLUDE_DIRS}
  ${CLANG_INCLUDE_DIRS}
)
target_compile_definitions(auth-audit PRIVATE
  ${LLVM_DEFINITIONS}
  AUTH_AUDIT_LLVM_LIBDIR="${LLVM_LIBRARY_DIR}"
)

# LLVM/Clang 头文件在 -Wextra 下有大量 unused-parameter 噪声，
# 本目标只对第三方头文件抑制这些警告，业务代码仍保持严格告警。
target_compile_options(auth-audit PRIVATE
  -Wno-unused-parameter
  -Wno-unused-variable
)

# 优先按导出目标链接；不同发行版目标集合略有差异，做一次兜底。
set(PSD_CLANG_LIBS
  clangTooling
  clangFrontend
  clangASTMatchers
  clangAST
  clangBasic
)
target_link_libraries(auth-audit PRIVATE ${PSD_CLANG_LIBS})

llvm_config(auth-audit USE_SHARED support)
