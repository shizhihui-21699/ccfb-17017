// 计数器/写入上下文夹具：期望 0 条发现。
// 专门回归“正常的计数累加写法不能误报”这一要求。
#include <map>
#include <string>
#include <unordered_map>

class Metrics {
public:
    void addEvent(const std::string& name) {
        counters_[name] = 0;          // 显式初始化：赋值 LHS
        counters_[name] = counters_.find(name)->second + 1;
        ++counters_[name];            // 前置自增
        counters_[name]++;            // 后置自增
        counters_[name] += 2;         // 复合赋值
        counters_[name] -= 1;
    }

    void nested(std::unordered_map<int, std::map<std::string, int>>& m,
                int tenant, const std::string& key) {
        m[tenant][key]++;             // 嵌套计数
        m[tenant][key] += 10;
        m[tenant].emplace(key, 0);    // 显式 emplace 与下标无关
    }

    // 只读侧全部走 find/contains，且是 const 成员函数
    int current(const std::string& name) const {
        auto it = counters_.find(name);
        return it == counters_.end() ? 0 : it->second;
    }

private:
    std::unordered_map<std::string, int> counters_;
};
