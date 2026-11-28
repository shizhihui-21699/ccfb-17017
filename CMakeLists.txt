cmake_minimum_required(VERSION 3.20)
# C 语言需要一并启用：LLVMConfig 依赖的 FindFFI 等模块会做
# check_c_source_compiles，只启用 CXX 会导致配置失败。
project(psd_auth LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# 必须在 add_subdirectory 之前启用，子目录里的 add_test 才会生效。
enable_testing()

add_compile_options(-Wall -Wextra -Wpedantic)

# 站台门权限查询层与演示/单元测试。
add_subdirectory(psd)

# 基于 Clang LibTooling 的授权审计工具。
# 仅当能找到 LLVM/Clang 的 CMake 包时启用，避免无 LLVM 环境下
# 整个工程无法配置。macOS Homebrew 的 LLVM 是 keg-only，
# 可通过 -DLLVM_DIR=... -DClang_DIR=... 或 scripts/build.sh 传入。
option(PSD_BUILD_CHECKER "构建基于 Clang 的 auth-audit 检查工具" ON)
if(PSD_BUILD_CHECKER)
  find_package(LLVM CONFIG QUIET)
  find_package(Clang CONFIG QUIET)
  if(LLVM_FOUND AND Clang_FOUND)
    add_subdirectory(checker)
  else()
    message(WARNING "未找到 LLVM/Clang CMake 包，跳过 auth-audit。"
                    "可执行 scripts/build.sh 自动定位 Homebrew LLVM。")
  endif()
endif()
