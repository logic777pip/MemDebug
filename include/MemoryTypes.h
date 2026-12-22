#pragma once

#include "MemoryScanner.h"
#include <string>
#include <vector>
#include <cstdint>

struct AddressEntry {
    std::wstring description;
    uintptr_t address = 0;
    ScanValueType type = ScanValueType::Int32;
    bool freeze = false;
    std::vector<uint8_t> freezeValue;
};
