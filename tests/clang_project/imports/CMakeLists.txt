# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.21)
project(lyra_native_import LANGUAGES C)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
add_library(native_provider SHARED provider.c)
# The provider must retain genuine exports; only its consumer is transformed.
set_target_properties(native_provider PROPERTIES C_COMPILER_LAUNCHER "" C_LINKER_LAUNCHER "")
add_executable(import_consumer consumer.c)
if(MSVC)
  target_compile_options(import_consumer PRIVATE /O1)
else()
  target_compile_options(import_consumer PRIVATE -O1)
endif()
target_link_libraries(import_consumer PRIVATE native_provider)
