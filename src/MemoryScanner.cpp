#include "MemoryScanner.h"
#include <cmath>
#include <cstring>
#include <sstream>
#include <iomanip>
#include <algorithm>

namespace {
template <typename T>
T ReadAs(const uint8_t* p) {
    T v{};
    std::memcpy(&v, p, sizeof(T));
    return v;
}

template <typename T>
bool ParseNumber(const std::string& text, T& out) {
    try {
        if constexpr (std::is_floating_point_v<T>) {
            size_t idx = 0;
            const double d = std::stod(text, &idx);
            if (idx == 0) return false;
            out = static_cast<T>(d);
            return true;
        } else {
            size_t idx = 0;
            long long v = 0;
            if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
                v = std::stoll(text, &idx, 16);
            } else {
                v = std::stoll(text, &idx, 10);
            }
            if (idx == 0) return false;
            out = static_cast<T>(v);
            return true;
        }
    } catch (...) {
        return false;
    }
}

bool ParseHexBytes(const std::string& text, std::vector<uint8_t>& out) {
    out.clear();
    std::string filtered;
    filtered.reserve(text.size());
    for (char c : text) {
        if (c == ' ' || c == '\t' || c == '-' || c == ',') continue;
        filtered.push_back(c);
    }
    if (filtered.empty() || (filtered.size() % 2) != 0) return false;
    for (size_t i = 0; i < filtered.size(); i += 2) {
        try {
            const auto byte = static_cast<uint8_t>(std::stoul(filtered.substr(i, 2), nullptr, 16));
            out.push_back(byte);
        } catch (...) {
            out.clear();
            return false;
        }
    }
    return !out.empty();
}
} // namespace

MemoryScanner::MemoryScanner(ProcessMemory& process) : process_(process) {}

void MemoryScanner::Reset() {
    results_.clear();
    scannedOnce_ = false;
    valueType_ = ScanValueType::Int32;
    valueSize_ = 4;
}

size_t MemoryScanner::ValueSize(ScanValueType type, size_t bytesLen) {
    switch (type) {
    case ScanValueType::Int8: return 1;
    case ScanValueType::Int16: return 2;
    case ScanValueType::Int32: return 4;
    case ScanValueType::Int64: return 8;
    case ScanValueType::Float: return 4;
    case ScanValueType::Double: return 8;
    case ScanValueType::Bytes: return bytesLen;
    }
    return 4;
}

bool MemoryScanner::ParseValue(ScanValueType type, const std::string& text, std::vector<uint8_t>& out) {
    out.clear();
    if (type == ScanValueType::Bytes) {
        return ParseHexBytes(text, out);
    }

    switch (type) {
    case ScanValueType::Int8: {
        int8_t v = 0;
        if (!ParseNumber(text, v)) return false;
        out.resize(1);
        std::memcpy(out.data(), &v, 1);
        return true;
    }
    case ScanValueType::Int16: {
        int16_t v = 0;
        if (!ParseNumber(text, v)) return false;
        out.resize(2);
        std::memcpy(out.data(), &v, 2);
        return true;
    }
    case ScanValueType::Int32: {
        int32_t v = 0;
        if (!ParseNumber(text, v)) return false;
        out.resize(4);
        std::memcpy(out.data(), &v, 4);
        return true;
    }
    case ScanValueType::Int64: {
        int64_t v = 0;
        if (!ParseNumber(text, v)) return false;
        out.resize(8);
        std::memcpy(out.data(), &v, 8);
        return true;
    }
    case ScanValueType::Float: {
        float v = 0;
        if (!ParseNumber(text, v)) return false;
        out.resize(4);
        std::memcpy(out.data(), &v, 4);
        return true;
    }
    case ScanValueType::Double: {
        double v = 0;
        if (!ParseNumber(text, v)) return false;
        out.resize(8);
        std::memcpy(out.data(), &v, 8);
        return true;
    }
    default:
        return false;
    }
}

std::string MemoryScanner::FormatValue(ScanValueType type, const std::vector<uint8_t>& data) {
    if (data.empty()) return {};
    std::ostringstream oss;
    switch (type) {
    case ScanValueType::Int8:
        if (data.size() >= 1) oss << static_cast<int>(ReadAs<int8_t>(data.data()));
        break;
    case ScanValueType::Int16:
        if (data.size() >= 2) oss << ReadAs<int16_t>(data.data());
        break;
    case ScanValueType::Int32:
        if (data.size() >= 4) oss << ReadAs<int32_t>(data.data());
        break;
    case ScanValueType::Int64:
        if (data.size() >= 8) oss << ReadAs<int64_t>(data.data());
        break;
    case ScanValueType::Float:
        if (data.size() >= 4) {
            oss << std::setprecision(7) << ReadAs<float>(data.data());
        }
        break;
    case ScanValueType::Double:
        if (data.size() >= 8) {
            oss << std::setprecision(15) << ReadAs<double>(data.data());
        }
        break;
    case ScanValueType::Bytes:
        for (size_t i = 0; i < data.size(); ++i) {
            if (i) oss << ' ';
            oss << std::uppercase << std::hex << std::setw(2) << std::setfill('0')
                << static_cast<int>(data[i]);
        }
        break;
    }
    return oss.str();
}

bool MemoryScanner::CompareExact(const uint8_t* mem, const std::vector<uint8_t>& value) const {
    return std::memcmp(mem, value.data(), value.size()) == 0;
}

bool MemoryScanner::CompareNumeric(const uint8_t* mem,
                                   ScanCompareType compare,
                                   const std::vector<uint8_t>& a,
                                   const std::vector<uint8_t>& b,
                                   const uint8_t* prev) const {
    auto cmpNumber = [&](auto cur, auto av, auto bv, auto pv) -> bool {
        using T = decltype(cur);
        switch (compare) {
        case ScanCompareType::Exact: return cur == av;
        case ScanCompareType::Bigger: return cur > av;
        case ScanCompareType::Smaller: return cur < av;
        case ScanCompareType::Between: return cur >= av && cur <= bv;
        case ScanCompareType::UnknownInitial: return true;
        case ScanCompareType::Changed: return cur != pv;
        case ScanCompareType::Unchanged: return cur == pv;
        case ScanCompareType::Increased: return cur > pv;
        case ScanCompareType::Decreased: return cur < pv;
        }
        return false;
    };

    switch (valueType_) {
    case ScanValueType::Int8:
        return cmpNumber(ReadAs<int8_t>(mem), ReadAs<int8_t>(a.data()),
                         b.empty() ? int8_t{} : ReadAs<int8_t>(b.data()),
                         prev ? ReadAs<int8_t>(prev) : int8_t{});
    case ScanValueType::Int16:
        return cmpNumber(ReadAs<int16_t>(mem), ReadAs<int16_t>(a.data()),
                         b.empty() ? int16_t{} : ReadAs<int16_t>(b.data()),
                         prev ? ReadAs<int16_t>(prev) : int16_t{});
    case ScanValueType::Int32:
        return cmpNumber(ReadAs<int32_t>(mem), ReadAs<int32_t>(a.data()),
                         b.empty() ? int32_t{} : ReadAs<int32_t>(b.data()),
                         prev ? ReadAs<int32_t>(prev) : int32_t{});
    case ScanValueType::Int64:
        return cmpNumber(ReadAs<int64_t>(mem), ReadAs<int64_t>(a.data()),
                         b.empty() ? int64_t{} : ReadAs<int64_t>(b.data()),
                         prev ? ReadAs<int64_t>(prev) : int64_t{});
    case ScanValueType::Float:
        return cmpNumber(ReadAs<float>(mem), ReadAs<float>(a.data()),
                         b.empty() ? 0.f : ReadAs<float>(b.data()),
                         prev ? ReadAs<float>(prev) : 0.f);
    case ScanValueType::Double:
        return cmpNumber(ReadAs<double>(mem), ReadAs<double>(a.data()),
                         b.empty() ? 0.0 : ReadAs<double>(b.data()),
                         prev ? ReadAs<double>(prev) : 0.0);
    case ScanValueType::Bytes:
        switch (compare) {
        case ScanCompareType::Exact: return CompareExact(mem, a);
        case ScanCompareType::Changed: return prev && std::memcmp(mem, prev, valueSize_) != 0;
        case ScanCompareType::Unchanged: return prev && std::memcmp(mem, prev, valueSize_) == 0;
        default: return CompareExact(mem, a);
        }
    }
    return false;
}

bool MemoryScanner::FirstScan(ScanValueType type,
                              ScanCompareType compare,
                              const std::string& valueA,
                              const std::string& valueB,
                              std::function<void(int percent)> progress) {
    if (!process_.IsAttached()) return false;

    std::vector<uint8_t> a;
    std::vector<uint8_t> b;
    if (compare != ScanCompareType::UnknownInitial) {
        if (!ParseValue(type, valueA, a)) return false;
        if (compare == ScanCompareType::Between && !ParseValue(type, valueB, b)) return false;
    } else {
        // placeholder size for unknown initial
        a.assign(ValueSize(type, 4), 0);
    }

    valueType_ = type;
    valueSize_ = (type == ScanValueType::Bytes) ? a.size() : ValueSize(type);
    if (valueSize_ == 0) return false;

    results_.clear();
    const auto regions = process_.EnumerateRegions(true);
    size_t total = 0;
    for (const auto& r : regions) total += r.size;
    size_t done = 0;

    constexpr size_t kMaxResults = 200000;

    for (const auto& region : regions) {
        if (region.size < valueSize_) {
            done += region.size;
            continue;
        }

        std::vector<uint8_t> buffer(region.size);
        SIZE_T bytesRead = 0;
        if (!ReadProcessMemory(process_.GetHandle(), reinterpret_cast<LPCVOID>(region.base),
                               buffer.data(), region.size, &bytesRead) ||
            bytesRead < valueSize_) {
            done += region.size;
            if (progress && total) progress(static_cast<int>(done * 100 / total));
            continue;
        }

        const size_t limit = bytesRead - valueSize_ + 1;
        for (size_t off = 0; off < limit; off += 1) {
            // alignment for non-byte types
            if (valueType_ != ScanValueType::Bytes && valueType_ != ScanValueType::Int8) {
                if ((off % valueSize_) != 0) continue;
            }

            const uint8_t* p = buffer.data() + off;
            bool hit = false;
            if (compare == ScanCompareType::UnknownInitial) {
                hit = true;
            } else if (valueType_ == ScanValueType::Bytes && compare == ScanCompareType::Exact) {
                hit = CompareExact(p, a);
            } else {
                hit = CompareNumeric(p, compare, a, b, nullptr);
            }

            if (hit) {
                ScanResult sr;
                sr.address = region.base + off;
                sr.current.assign(p, p + valueSize_);
                sr.previous = sr.current;
                results_.push_back(std::move(sr));
                if (results_.size() >= kMaxResults) {
                    scannedOnce_ = true;
                    if (progress) progress(100);
                    return true;
                }
            }
        }

        done += region.size;
        if (progress && total) progress(static_cast<int>(done * 100 / total));
    }

    scannedOnce_ = true;
    if (progress) progress(100);
    return true;
}

bool MemoryScanner::NextScan(ScanCompareType compare,
                             const std::string& valueA,
                             const std::string& valueB,
                             std::function<void(int percent)> progress) {
    if (!process_.IsAttached() || !scannedOnce_) return false;

    std::vector<uint8_t> a;
    std::vector<uint8_t> b;
    const bool needsValue =
        compare == ScanCompareType::Exact || compare == ScanCompareType::Bigger ||
        compare == ScanCompareType::Smaller || compare == ScanCompareType::Between;

    if (needsValue) {
        if (!ParseValue(valueType_, valueA, a)) return false;
        if (compare == ScanCompareType::Between && !ParseValue(valueType_, valueB, b)) return false;
        if (valueType_ == ScanValueType::Bytes) valueSize_ = a.size();
    }

    std::vector<ScanResult> next;
    next.reserve(results_.size());

    const size_t total = results_.empty() ? 1 : results_.size();
    for (size_t i = 0; i < results_.size(); ++i) {
        auto& old = results_[i];
        std::vector<uint8_t> cur(valueSize_);
        if (!process_.Read(old.address, cur.data(), valueSize_)) {
            continue;
        }

        bool hit = false;
        if (needsValue) {
            hit = CompareNumeric(cur.data(), compare, a, b, old.current.data());
        } else {
            hit = CompareNumeric(cur.data(), compare, old.current, b, old.current.data());
        }

        if (hit) {
            ScanResult sr;
            sr.address = old.address;
            sr.previous = old.current;
            sr.current = std::move(cur);
            next.push_back(std::move(sr));
        }

        if (progress && (i % 256 == 0)) {
            progress(static_cast<int>((i + 1) * 100 / total));
        }
    }

    results_.swap(next);
    if (progress) progress(100);
    return true;
}
