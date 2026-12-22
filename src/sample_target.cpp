#include <Windows.h>
#include <cstdio>
#include <thread>
#include <chrono>

// Globals keep addresses stable while the process is running.
int g_health = 100;
float g_speed = 1.5f;
long long g_score = 12345;

int main() {
    std::printf("MemDebug sample target\n");
    std::printf("PID = %lu\n", GetCurrentProcessId());
    std::printf("&g_health = %p (int, start=100)\n", (void*)&g_health);
    std::printf("&g_speed  = %p (float, start=1.5)\n", (void*)&g_speed);
    std::printf("&g_score  = %p (int64, start=12345)\n", (void*)&g_score);
    std::printf("Press Ctrl+C to exit. Values change every second.\n");

    int tick = 0;
    while (true) {
        ++tick;
        if (tick % 5 == 0) {
            g_health -= 1;
            if (g_health < 0) g_health = 100;
        }
        g_speed += 0.01f;
        g_score += 3;
        std::printf("\rhealth=%d speed=%.2f score=%lld   ", g_health, g_speed, g_score);
        std::fflush(stdout);
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    return 0;
}
