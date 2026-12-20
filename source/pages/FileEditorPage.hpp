#pragma once

#include <borealis.hpp>
#include <cstdint>
#include <string>
#include <vector>

class FileEditorPage {
 public:
  enum class Mode {
    AUTO,
    TEXT,
    HEX
  };

  static void open(const std::string &filePath, Mode initialMode = Mode::AUTO);
};