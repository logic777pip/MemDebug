#pragma once

#include "ProcessMemory.h"
#include <functional>
#include <atomic>

enum class ScanValueType {
    Int8,
    Int16,
    Int32,
    Int64,
    Float,
    Double,
    Bytes
};

enum class ScanCompareType {
    Exact,
    Bigger,
    Smaller,
    Between,
    UnknownInitial,
    Changed,
    Unchanged,
    Increased,
    Decreased
};

struct ScanResult {
    uintptr_t address = 0;
    std::vector<uint8_t> current;
    std::vector<uint8_t> previous;
};

class MemoryScanner {
public:
    explicit MemoryScanner(ProcessMemory& process);

    void Reset();
    bool FirstScan(ScanValueType type,
                   ScanCompareType compare,
                   const std::string& valueA,
                   const std::string& valueB = {},
                   std::function<void(int percent)> progress = {});
    bool NextScan(ScanCompareType compare,
                  const std::string& valueA,
                  const std::string& valueB = {},
                  std::function<void(int percent)> progress = {});

    const std::vector<ScanResult>& Results() const { return results_; }
    size_t ResultCount() const { return results_.size(); }
    ScanValueType ValueType() const { return valueType_; }
    bool HasResults() const { return !results_.empty() || scannedOnce_; }
    bool ScannedOnce() const { return scannedOnce_; }

    static size_t ValueSize(ScanValueType type, size_t bytesLen = 0);
    static bool ParseValue(ScanValueType type, const std::string& text, std::vector<uint8_t>& out);
    static std::string FormatValue(ScanValueType type, const std::vector<uint8_t>& data);

private:
    bool CompareExact(const uint8_t* mem, const std::vector<uint8_t>& value) const;
    bool CompareNumeric(const uint8_t* mem,
                        ScanCompareType compare,
                        const std::vector<uint8_t>& a,
                        const std::vector<uint8_t>& b,
                        const uint8_t* prev) const;

    ProcessMemory& process_;
    std::vector<ScanResult> results_;
    ScanValueType valueType_ = ScanValueType::Int32;
    bool scannedOnce_ = false;
    size_t valueSize_ = 4;
};
