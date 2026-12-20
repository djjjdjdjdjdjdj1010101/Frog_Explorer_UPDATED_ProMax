#pragma once

#include <functional>

class MainThreadQueue {
 public:
  static void post(std::function<void()> task);
  static void drain();
  static void clear();
};