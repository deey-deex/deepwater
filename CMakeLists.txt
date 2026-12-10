cmake_minimum_required(VERSION 3.20)
project(deepwater LANGUAGES CXX VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if (MSVC)
  add_compile_options(/W4 /permissive- /utf-8)
else()
  add_compile_options(-Wall -Wextra -Wpedantic)
endif()

add_library(deepwater_core STATIC
  src/pe.cpp
  src/trust.cpp
  src/kdll.cpp
  src/protect.cpp
  src/scan.cpp
  src/catalog.cpp
  src/verdict.cpp
  src/procmon.cpp
  src/pml.cpp
  src/loadscan.cpp
  src/acl.cpp
  src/hijack.cpp
  src/proxy.cpp
  src/convert.cpp
  src/toolchain.cpp
  src/workflow.cpp
  src/validate.cpp
  src/gui.cpp
)
target_include_directories(deepwater_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
if (WIN32)
  # comctl32: InitCommonControlsEx + subclassing from the GUI shell (gui.cpp)
  # windowscodecs: WIC decode of the embedded deep-water backdrop (gui.cpp)
  # shlwapi: PathFileExistsW used by the Convert tab (gui.cpp)
  target_link_libraries(deepwater_core PUBLIC wintrust crypt32 comctl32 windowscodecs shlwapi)
endif()

add_executable(deepwater src/main.cpp)
target_link_libraries(deepwater PRIVATE deepwater_core)

# Phase 9: the Win32 shell. WINDOWS subsystem (no console), same core.
# Phase 11: bake the deep-water backdrop PNG into the exe (RCDATA resource).
configure_file(src/gui.rc.in ${CMAKE_CURRENT_BINARY_DIR}/gui_rc.rc @ONLY)
add_executable(deepwater_gui WIN32 src/gui_main.cpp
               ${CMAKE_CURRENT_BINARY_DIR}/gui_rc.rc)
target_link_libraries(deepwater_gui PRIVATE deepwater_core)

enable_testing()
add_executable(deepwater_tests tests/test_pe.cpp)
target_link_libraries(deepwater_tests PRIVATE deepwater_core)
# argv[1] = source dir, so the tests can reach committed fixtures (trace capture)
add_test(NAME pe_core COMMAND deepwater_tests ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME cli_selftest COMMAND deepwater selftest)

# Controlled sideloading host: performs known loader probes so capture-based
# triage (Phase 2) and the end-to-end validation (Phase 8) have a subject
# whose outcome is predetermined.
add_executable(deepwater_host tests/host_fixture.cpp)
