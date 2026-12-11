cmake_minimum_required(VERSION 3.20)
project(deepwater LANGUAGES CXX VERSION 0.12.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if (MSVC)
  add_compile_options(/W4 /permissive- /utf-8)
else()
  add_compile_options(-Wall -Wextra -Wpedantic)
endif()

if (MINGW)
  # llvm-mingw links libc++/libunwind as import-library DLL dependencies by
  # default (libc++.dll, libunwind.dll); that forces every exe to ship with
  # runtime DLLs. Link them statically so each artifact is self-contained.
  add_link_options(-static)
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
  src/craft.cpp
  src/toolchain.cpp
  src/workflow.cpp
  src/validate.cpp
  src/gui.cpp
)
target_include_directories(deepwater_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
# Phase 12: the craft capsule codec (src/craft.cpp) uses zlib for deflate.
# ZLIB is available system-wide on Linux and via vcpkg/the Windows SDK on
# Windows; find_package falls back to a header-only search if needed.
find_package(ZLIB REQUIRED)
target_link_libraries(deepwater_core PUBLIC ZLIB::ZLIB)
if (WIN32)
  # comctl32: InitCommonControlsEx + subclassing from the GUI shell (gui.cpp)
  # windowscodecs: WIC decode of the embedded deep-water backdrop (gui.cpp)
  # shlwapi: PathFileExistsW used by the Convert tab (gui.cpp)
  target_link_libraries(deepwater_core PUBLIC wintrust crypt32 comctl32 windowscodecs shlwapi)
  # mingw gates some wintrust fields (WINTRUST_CATALOG_INFO::hCatAdmin) and
  # other Win8+ surfaces behind NTDDI_VERSION; deepwater targets Win10/11.
  add_compile_definitions(NTDDI_VERSION=NTDDI_WIN8)
endif()

add_executable(deepwater src/main.cpp)
target_link_libraries(deepwater PRIVATE deepwater_core)

# Phase 9: the Win32 shell. WINDOWS subsystem (no console), same core.
# Phase 11: bake the deep-water backdrop PNG into the exe (RCDATA resource).
configure_file(src/gui.rc.in ${CMAKE_CURRENT_BINARY_DIR}/gui_rc.rc @ONLY)
add_executable(deepwater_gui WIN32 src/gui_main.cpp
               ${CMAKE_CURRENT_BINARY_DIR}/gui_rc.rc)
target_link_libraries(deepwater_gui PRIVATE deepwater_core)
if (MINGW)
  # the shell entry is wWinMain — mingw's CRT only reaches it with -municode
  target_compile_options(deepwater_gui PRIVATE -municode)
  target_link_options(deepwater_gui PRIVATE -municode)
endif()

enable_testing()
add_executable(deepwater_tests tests/test_pe.cpp)
target_link_libraries(deepwater_tests PRIVATE deepwater_core)
# argv[1] = source dir, so the tests can reach committed fixtures (trace capture)
add_test(NAME pe_core COMMAND deepwater_tests ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME cli_selftest COMMAND deepwater selftest)

# Phase 12: craft capsule codec tests. Platform-agnostic (no windows.h) —
# builds and runs on Linux for CI as well as Windows. Covers ChaCha20,
# SHA-256, capsule pack/unpack/decrypt round-trip (deflate on/off), tamper
# detection, and PE overlay append/extract/round-trip. Links craft.cpp
# directly (not deepwater_core) so it stays buildable on Linux where the
# rest of the core needs windows.h.
add_executable(deepwater_craft_tests tests/test_craft_codec.cpp src/craft.cpp)
target_include_directories(deepwater_craft_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(deepwater_craft_tests PRIVATE ZLIB::ZLIB)
add_test(NAME craft_codec COMMAND deepwater_craft_tests)

# Phase 12: the runtime overlay-loader stub. Freestanding C, built only on
# Windows (it targets the Win32/PE loader and uses GS-segment PEB access).
# It is NOT linked into deepwater_core; users compile it into a generated
# proxy DLL alongside that DLL's own exports. We expose it as a static
# library so projects can link it, and so the sources ship in the build.
if (WIN32)
  enable_language(C)
  set(CMAKE_C_STANDARD 11)
  add_library(deepwater_loader STATIC runtime/dw_loader.c runtime/puff.c)
  target_include_directories(deepwater_loader PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/runtime)
  # freestanding-ish: no CRT expectations beyond what the host process imports
  if (MSVC)
    target_compile_options(deepwater_loader PRIVATE /W4)
  else()
    target_compile_options(deepwater_loader PRIVATE -Wall -Wextra -Wno-unused-parameter)
  endif()
endif()

# Controlled sideloading host: performs known loader probes so capture-based
# triage (Phase 2) and the end-to-end validation (Phase 8) have a subject
# whose outcome is predetermined.
add_executable(deepwater_host tests/host_fixture.cpp)
