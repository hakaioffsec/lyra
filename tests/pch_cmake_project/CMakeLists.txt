# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)
project(lyra_pch_oracle LANGUAGES CXX)

if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR
   CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
  message(FATAL_ERROR "This oracle requires the ordinary prepared clang++ driver")
endif()

find_package(Threads REQUIRED)
add_executable(pch_oracle main.cpp effects.cpp)
target_compile_features(pch_oracle PRIVATE cxx_std_17)
target_compile_options(pch_oracle PRIVATE -O1 -g -fexceptions -fcxx-exceptions)
target_include_directories(pch_oracle PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include with spaces")
target_precompile_headers(pch_oracle PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include with spaces/pch.hpp")
target_link_libraries(pch_oracle PRIVATE Threads::Threads)
set_target_properties(pch_oracle PROPERTIES
  CXX_EXTENSIONS OFF
  MSVC_RUNTIME_LIBRARY MultiThreadedDLL
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
