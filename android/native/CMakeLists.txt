# CMakeLists.txt for Native Security Library
# 
# Add to your android/app/build.gradle:
# android {
#     externalNativeBuild {
#         cmake {
#             path "src/main/cpp/CMakeLists.txt"
#         }
#     }
# }

cmake_minimum_required(VERSION 3.10.2)

project("native_security")

# Enable all warnings and treat them as errors
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Werror -fvisibility=hidden")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Werror -fvisibility=hidden")

# Strip symbols in release builds (harder to reverse engineer)
set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -s")
set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} -s")

# Disable frame pointers (makes stack traces harder)
set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -fomit-frame-pointer")
set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} -fomit-frame-pointer")

# Enable position-independent code
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Add the native security library
add_library(
    native_security
    SHARED
    native_security.c
)

# Link against Android libraries
target_link_libraries(
    native_security
    android
    log
    dl
)

# Hide all symbols except JNI exports
set_target_properties(
    native_security
    PROPERTIES
    CXX_VISIBILITY_PRESET hidden
    C_VISIBILITY_PRESET hidden
)
