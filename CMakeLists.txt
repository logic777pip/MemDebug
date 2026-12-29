cmake_minimum_required(VERSION 3.16)
project(MemDebug LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(MemDebug WIN32
    src/main.cpp
    src/AppWindow.cpp
    src/ProcessMemory.cpp
    src/MemoryScanner.cpp
    src/HttpClient.cpp
    src/AiAgent.cpp
    src/InjectHook.cpp
    src/LocalApi.cpp
    src/DynamicAnalyzer.cpp
)

target_include_directories(MemDebug PRIVATE include)
target_compile_definitions(MemDebug PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(MemDebug PRIVATE Comctl32 Advapi32 Psapi Shlwapi User32 Gdi32 Winhttp Shell32 Comdlg32 Ws2_32)

# 本地 agent 接口自检（控制台）
add_executable(MemDebugAgentApiTest src/agent_api_selftest.cpp src/LocalApi.cpp src/DynamicAnalyzer.cpp)
target_include_directories(MemDebugAgentApiTest PRIVATE include)
target_compile_definitions(MemDebugAgentApiTest PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(MemDebugAgentApiTest PRIVATE Ws2_32 Advapi32)

if(MSVC)
    target_compile_options(MemDebug PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(MemDebug PRIVATE -Wall -Wextra)
endif()

add_executable(SampleTarget src/sample_target.cpp)
target_compile_definitions(SampleTarget PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)

add_library(SampleInjectDll SHARED src/sample_inject_dll.cpp)
target_compile_definitions(SampleInjectDll PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
set_target_properties(SampleInjectDll PROPERTIES PREFIX "" OUTPUT_NAME "SampleInjectDll")

if(MSVC)
    target_compile_options(SampleTarget PRIVATE /utf-8)
    target_compile_options(SampleInjectDll PRIVATE /utf-8)
endif()
