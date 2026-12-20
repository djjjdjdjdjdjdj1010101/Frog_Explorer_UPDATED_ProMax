#include "MainPage.hpp"

#include <switch.h>

#include <borealis.hpp>

#include "ExplorerTab.hpp"
#include "TransferTab.hpp"

MainPage::MainPage() : TabFrame() {
  this->setTitle("Frog Explorer");
  this->setIcon("romfs:/icon/borealis.jpg");

  this->addTab("Frogsplorer", new ExplorerTab(this));
  this->addTab("Transfer", new TransferTab());
}

std::list<std::string> MainPage::getBuffer() { return this->buffer; }

void MainPage::pushToBuffer(std::string something) {
  buffer.push_back(something);
  this->setFooterText("Buffer files count: " + std::to_string(buffer.size()));
}

MainPage::BufferType MainPage::getBufferType() { return this->bufferType; }

void MainPage::setBufferType(BufferType bufferType) {
  this->bufferType = bufferType;
}

void MainPage::clearBuffer() {
  this->bufferType = BufferType::NONE;
  this->buffer.clear();
  this->setFooterText("");
}