// 安全写法夹具：期望 0 条发现。
// find()/at()、const 路径、非关联容器下标、计数器写入上下文都不得误报。
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

enum class SafePermission {
    None       = 0,   // 零值是最低权限，名称不含高权限关键字
    Operator   = 1,
    Maintainer = 3,
};

using Table = std::map<std::string, SafePermission>;

// find() 路径
bool mayBypassFind(const Table& table, const std::string& id) {
    auto it = table.find(id);
    return it != table.end() && it->second == SafePermission::Maintainer;
}

// at() 路径（越界抛异常而非插入）
SafePermission levelAt(const Table& table, const std::string& id) {
    return table.at(id);
}

// 自定义表：const 下标是真正的只读重载，不能报
class FixedTable {
public:
    SafePermission operator[](const std::string&) const {
        return SafePermission::None;
    }
};
bool queryConstOperator(const FixedTable& t, const std::string& id) {
    return t[id] == SafePermission::Maintainer;
}

// vector / 原生数组下标与关联容器无关
int vectorIndex(const std::vector<int>& v, std::size_t i) {
    return v[i];
}
int arrayIndex(int* a, int i) {
    return a[i];
}

// 计数器：operator[] 的写入上下文是正常用法
struct Stats {
    std::unordered_map<std::string, int> hits;

    void record(const std::string& key) {
        hits[key] = 1;             // 普通赋值 LHS，不算只读查询
        ++hits[key];               // 自增
        hits[key] += 1;            // 复合赋值
        hits[key]--;
    }

    void appendNested(std::map<std::string, std::vector<int>>& m,
                      const std::string& key, int value) {
        m[key].push_back(value);   // 对下标结果调用非 const 方法 = 写入
    }

    // 只读查询一律 find，且 const 方法内没有任何下标
    int readOnly(const std::string& key) const {
        auto it = hits.find(key);
        return it == hits.end() ? 0 : it->second;
    }
};
