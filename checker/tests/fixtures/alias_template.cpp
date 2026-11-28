// 别名与模板穿透夹具。
// 难点一：using / typedef / 模板别名会隐藏真实容器类型；
// 未实例化的模板里，依赖名上的下标先报 dependent，实例化后定性。
#include <map>
#include <string>
#include <unordered_map>

enum class Level {
    Guest      = 0,
    Operator   = 1,
    Supervisor = 2,
};

// 层层别名：真实类型仍是 std::map
using StringMap = std::map<std::string, Level>;
typedef StringMap AuthMap;
using MapOfMap = std::map<int, AuthMap>;

bool viaAliases(AuthMap& m, const std::string& id) {
    return m[id] == Level::Supervisor;   // 期望: auth-implicit-insertion
}

// 模板别名
template <class K, class V>
using AliasToUnordered = std::unordered_map<K, V>;

bool viaTemplateAlias(AliasToUnordered<std::string, Level>& m,
                      const std::string& id) {
    Level v = m[id];                     // 期望: auth-implicit-insertion
    return v == Level::Operator;
}

// 泛型容器：模板定义处无法定型 -> auth-dependent-subscript；
// 实例化（文件底部）后真实类型是 std::map -> auth-implicit-insertion。
template <class Container, class Key>
bool genericLookup(Container& c, const Key& key) {
    return c[key] == Level::Supervisor; // 期望: dependent + 实例化定性
}

// const 泛型路径：若容器是 const 且只支持 const 下标则安全；
// 标准 map 在此根本无法通过编译，这里只演示自定义只读容器不被误报。
template <class Container, class Key>
Level genericConstLookup(const Container& c, const Key& key) {
    return c[key];                       // const 重载 -> 不报
}

struct ReadOnlyMap {
    Level operator[](const std::string&) const { return Level::Guest; }
};

// 模板里的写入上下文同样不能误报：自增/赋值 LHS 是合法计数写法。
template <class CounterMap, class Key>
void genericBump(CounterMap& counters, const Key& key) {
    ++counters[key];          // 写入：不报
    counters[key] += 1;       // 写入：不报
    counters[key] = 0;        // 写入：不报
}

void instantiate() {
    std::map<std::string, Level> real;
    (void)genericLookup(real, std::string("x"));

    ReadOnlyMap ro;
    (void)genericConstLookup(ro, std::string("x"));

    std::unordered_map<std::string, int> counter;
    genericBump(counter, std::string("n"));
}
