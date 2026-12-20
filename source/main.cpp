#include <borealis.hpp>
#include <cstdlib>

#include "pages/MainPage.hpp"
#include "utils/MainThreadQueue.hpp"

int main(int argc, char **argv) {
  if (!brls::Application::init("Frog")) {
    brls::Logger::error("Unable to init Frog");
    return EXIT_FAILURE;
  }

  brls::Application::pushView(new MainPage());

  while (brls::Application::mainLoop()) {
    MainThreadQueue::drain();
  }

  MainThreadQueue::clear();
  return EXIT_SUCCESS;
}