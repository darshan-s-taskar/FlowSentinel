#include "dpi_engine.h"

#include <utility>

DpiEngine::DpiEngine(DpiEngineConfig config)
    : config_(std::move(config)) {}

int DpiEngine::run() {
    return 0;
}

const DpiReport& DpiEngine::report() const {
    return report_;
}
