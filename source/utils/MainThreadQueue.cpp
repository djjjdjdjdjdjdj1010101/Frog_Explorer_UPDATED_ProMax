#include "MainThreadQueue.hpp"

#include <mutex>
#include <vector>

namespace {
std::mutex g_queueMutex;
std::vector<std::function<void()>> g_tasks;
}  // namespace

void MainThreadQueue::post(std::function<void()> task) {
  if (!task) return;
  std::lock_guard<std::mutex> lock(g_queueMutex);
  g_tasks.push_back(std::move(task));
}

void MainThreadQueue::drain() {
  std::vector<std::function<void()>> local;
  {
    std::lock_guard<std::mutex> lock(g_queueMutex);
    if (g_tasks.empty()) return;
    local.swap(g_tasks);
  }
  for (auto &task : local) {
    if (task) task();
  }
}

void MainThreadQueue::clear() {
  std::lock_guard<std::mutex> lock(g_queueMutex);
  g_tasks.clear();
}