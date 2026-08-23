cmake_minimum_required(VERSION 3.15)
project(blaze CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4 /O2 /utf-8)
else()
    add_compile_options(-Wall -Wextra -O2)
endif()

add_library(blaze STATIC
    src/http_server_impl.cpp
    src/server_impl.cpp
    src/ws_impl.cpp
)
target_include_directories(blaze PUBLIC include)

if(WIN32)
    target_link_libraries(blaze PUBLIC ws2_32)
endif()

add_executable(blaze src/main.cpp)
target_link_libraries(blaze PRIVATE blaze)
