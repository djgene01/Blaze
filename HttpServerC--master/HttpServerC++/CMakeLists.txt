cmake_minimum_required(VERSION 3.5)
project(HttpServerCxx)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -pthread")

add_executable(HttpServer HttpServer.cpp)
