# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)
# The graph below declares its PCM/object dependencies. Linker-generated
# depfiles can split spaced object paths; use CMake's declared link graph.
set(CMAKE_LINK_DEPENDS_USE_LINKER FALSE)
project(lyra_modules_oracle LANGUAGES CXX)

if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR
   CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
  message(FATAL_ERROR "This oracle requires the ordinary prepared clang++ driver")
endif()
if(NOT CMAKE_GENERATOR STREQUAL "Ninja" OR NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
  message(FATAL_ERROR "This explicit two-phase oracle requires single-config Ninja Debug")
endif()
# Deliberately explicit PCM rules, not FILE_SET or automatic module scanning.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
find_package(Threads REQUIRED)
separate_arguments(module_flags NATIVE_COMMAND "${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_DEBUG}")
list(APPEND module_flags "--target=${CMAKE_CXX_COMPILER_TARGET}" -std=c++20)
if(APPLE AND CMAKE_OSX_DEPLOYMENT_TARGET)
  list(APPEND module_flags "-mmacosx-version-min=${CMAKE_OSX_DEPLOYMENT_TARGET}")
endif()
if(CMAKE_CXX_COMPILER_TARGET MATCHES "-msvc$")
  set(runtime_options "CMAKE_CXX_COMPILE_OPTIONS_MSVC_RUNTIME_LIBRARY_${CMAKE_MSVC_RUNTIME_LIBRARY}")
  if(NOT DEFINED ${runtime_options})
    message(FATAL_ERROR "Missing Clang MSVC runtime compile options")
  endif()
  list(APPEND module_flags ${${runtime_options}})
endif()

set(cache_dir "${CMAKE_CURRENT_BINARY_DIR}/module cache")
file(MAKE_DIRECTORY "${cache_dir}")
set(base_pcm "${cache_dir}/base.pcm")
set(part_pcm "${cache_dir}/sample-part.pcm")
set(sample_pcm "${cache_dir}/sample.pcm")
set(base_binding "-fmodule-file=base=${base_pcm}")
set(part_binding "-fmodule-file=sample:part=${part_pcm}")
set(sample_binding "-fmodule-file=sample=${sample_pcm}")

function(add_explicit_module stem source pcm)
  cmake_parse_arguments(MODULE "" "" "BINDINGS;DEPENDENCIES" ${ARGN})
  set(object "${cache_dir}/${stem}${CMAKE_CXX_OUTPUT_EXTENSION}")
  add_custom_command(OUTPUT "${pcm}"
    COMMAND ${CMAKE_CXX_COMPILER_LAUNCHER} "${CMAKE_CXX_COMPILER}" ${module_flags}
      ${MODULE_BINDINGS} --precompile -x c++-module "${CMAKE_CURRENT_SOURCE_DIR}/${source}"
      -MD -MF "${pcm}.d" -MQ "${pcm}" -o "${pcm}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/${source}" ${MODULE_DEPENDENCIES}
    DEPFILE "${pcm}.d"
    VERBATIM COMMAND_EXPAND_LISTS)
  add_custom_command(OUTPUT "${object}"
    COMMAND ${CMAKE_CXX_COMPILER_LAUNCHER} "${CMAKE_CXX_COMPILER}" ${module_flags}
      ${MODULE_BINDINGS} -x pcm -c "${pcm}"
      -o "${object}"
    DEPENDS "${pcm}" ${MODULE_DEPENDENCIES}
    VERBATIM COMMAND_EXPAND_LISTS)
  set_source_files_properties("${object}" PROPERTIES GENERATED TRUE EXTERNAL_OBJECT TRUE)
  set(module_objects ${module_objects} "${object}" PARENT_SCOPE)
endfunction()

add_explicit_module(base base.cppm "${base_pcm}")
add_explicit_module(sample-part part.cppm "${part_pcm}"
  BINDINGS "${base_binding}" DEPENDENCIES "${base_pcm}")
add_explicit_module(sample sample.cppm "${sample_pcm}"
  BINDINGS "${base_binding}" "${part_binding}" DEPENDENCIES "${base_pcm}" "${part_pcm}")
add_custom_target(module_caches DEPENDS "${base_pcm}" "${part_pcm}" "${sample_pcm}")

add_executable(modules_oracle main.cpp peer.cpp ${module_objects})
add_dependencies(modules_oracle module_caches)
set_source_files_properties(main.cpp peer.cpp PROPERTIES
  OBJECT_DEPENDS "${base_pcm};${part_pcm};${sample_pcm}")
target_compile_options(modules_oracle PRIVATE "${base_binding}" "${part_binding}" "${sample_binding}")
target_link_libraries(modules_oracle PRIVATE Threads::Threads)
set_target_properties(modules_oracle PROPERTIES
  CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
  MSVC_RUNTIME_LIBRARY "${CMAKE_MSVC_RUNTIME_LIBRARY}"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
