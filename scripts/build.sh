#!/usr/bin/env bash
# 一键构建：优先使用 Homebrew 的 LLVM/Clang（macOS 上其 CMake 包
# 位于 keg-only 路径），失败时退回系统编译器只构建业务层。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${ROOT}/build"

LLVM_PREFIX=""
for candidate in /opt/homebrew/opt/llvm /usr/local/opt/llvm; do
  if [ -f "${candidate}/lib/cmake/clang/ClangConfig.cmake" ]; then
    LLVM_PREFIX="${candidate}"
    break
  fi
done

if [ -n "${LLVM_PREFIX}" ]; then
  echo ">> 使用 ${LLVM_PREFIX} 中的 Clang 构建全部目标（含 auth-audit）"
  cmake -S "${ROOT}" -B "${BUILD}" -G "Unix Makefiles" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER="${LLVM_PREFIX}/bin/clang" \
    -DCMAKE_CXX_COMPILER="${LLVM_PREFIX}/bin/clang++" \
    -DLLVM_DIR="${LLVM_PREFIX}/lib/cmake/llvm" \
    -DClang_DIR="${LLVM_PREFIX}/lib/cmake/clang"
else
  echo ">> 未找到 Homebrew LLVM，仅构建站台门业务层与单元测试"
  cmake -S "${ROOT}" -B "${BUILD}" -G "Unix Makefiles" \
    -DCMAKE_BUILD_TYPE=Release -DPSD_BUILD_CHECKER=OFF
fi

cmake --build "${BUILD}" -j"$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
ctest --test-dir "${BUILD}" --output-on-failure
