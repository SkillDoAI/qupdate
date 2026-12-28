# A project with an mbedTLS of its own, in the most careless way there is, that adds this library
cmake_minimum_required(VERSION 3.18...4.1)
project(embed C)
include_directories(own)
if(LEAK) # a setting that reaches the library without its knowing must not build
    add_compile_definitions(QU_REQUIRE_P256_ONLY)
endif()
add_subdirectory(${QU_DIR} qu)
add_library(own STATIC own/mbedtls.c)
add_executable(embed main.c)
target_link_libraries(embed PRIVATE own qupdate::qupdate)
