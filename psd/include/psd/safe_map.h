#pragma once

#include <optional>
#include <type_traits>

namespace psd {

// 关联容器的“只读查询”工具集。
//
// 渗透事故的根因是用 operator[] 做权限查表：
//   if (permissions[staffId] == PermissionLevel::Maintainer)   // 危险
// 当 staffId 不存在时，operator[] 会隐式插入一个值初始化条目；
// 在旧设计里值初始化恰好用零值（=维护模式最高权限），于是
// 任意不存在的工号第一次查询即永久获得旁路权限。
//
// 这里的所有函数只调用 find() / 迭代器比较，绝不调用 operator[]，
// 因此对 const 与非 const 容器都保证：
//   * 键不存在 -> 容器状态不变，返回 std::nullopt；
//   * 键存在     -> 返回指向已有值的指针/optional，不产生插入。
//
// 模板刻意不限制容器类别：std::map、std::unordered_map 以及将来
// 换成自定义包装类型，只要提供 find()/end() 就能复用。
// 这也要求配套的静态检查工具能穿透别名与模板看到真实容器。

// 键存在时返回指向值的指针（保持容器本身的 const 性），否则 nullptr。
template <class Map, class Key>
auto safeLookup(Map& container, const Key& key)
    -> std::add_pointer_t<std::conditional_t<
        std::is_const_v<Map>,
        const typename std::remove_reference_t<Map>::mapped_type,
        typename std::remove_reference_t<Map>::mapped_type>> {
    auto it = container.find(key);
    if (it == container.end()) {
        return nullptr;
    }
    return &it->second;
}

// 键存在时返回值的拷贝，否则 std::nullopt。
// 适用于权限枚举这类小对象，调用方不需要关心迭代器生命周期。
template <class Map, class Key>
std::optional<typename std::remove_reference_t<Map>::mapped_type>
safeGet(const Map& container, const Key& key) {
    auto it = container.find(key);
    if (it == container.end()) {
        return std::nullopt;
    }
    return it->second;
}

// 仅判断键是否存在，不插入任何条目。
template <class Map, class Key>
bool safeContains(const Map& container, const Key& key) {
    return container.find(key) != container.end();
}

}  // namespace psd
