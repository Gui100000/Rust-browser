cmake_minimum_required(VERSION 3.22.1)
project(browser_jni LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Resolve browser_app_ffi.h from the workspace crate (overridable via -DBROWSER_FFI_INCLUDE_DIR)
if(NOT DEFINED BROWSER_FFI_INCLUDE_DIR)
    set(BROWSER_FFI_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../crates/browser-app-ffi/include")
endif()

set(BROWSER_FFI_LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs/${ANDROID_ABI}")

if(NOT EXISTS "${BROWSER_FFI_INCLUDE_DIR}/browser_app_ffi.h")
    message(FATAL_ERROR "Missing browser_app_ffi.h at ${BROWSER_FFI_INCLUDE_DIR}/browser_app_ffi.h")
endif()

if(NOT EXISTS "${BROWSER_FFI_LIB_DIR}/libbrowser_app_ffi.so")
    message(FATAL_ERROR "Missing libbrowser_app_ffi.so at ${BROWSER_FFI_LIB_DIR}/libbrowser_app_ffi.so")
endif()

add_library(browser_jni SHARED browser_jni.c)

target_include_directories(browser_jni PRIVATE "${BROWSER_FFI_INCLUDE_DIR}")

# Link using -L + -lbrowser_app_ffi so DT_NEEDED records the clean soname
# (libbrowser_app_ffi.so) rather than an absolute build-host path.
target_link_directories(browser_jni PRIVATE "${BROWSER_FFI_LIB_DIR}")
target_link_libraries(browser_jni PRIVATE browser_app_ffi log)

target_compile_options(browser_jni PRIVATE -Wall -Wextra -Werror)
