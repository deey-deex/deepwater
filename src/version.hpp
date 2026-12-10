// language: C++, file: src/version.hpp, target: Windows 11, MSVC (C++17)
// deepwater build identity — single source of truth.
//
// Every surface that states a version reads this one constant: the CLI
// (`deepwater version`), the generated proxy sources (.def / .asm / .cpp /
// build.bat banners) and the GUI About box. Bump it here, nowhere else.
#pragma once

namespace deepwater {

inline constexpr const char* kVersion = "deepwater 0.10.0 (phase 10)";

} // namespace deepwater
