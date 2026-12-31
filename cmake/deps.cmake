# mbedTLS, mldsa-native and slhdsa-c: from a folder of yours (QU_MBEDTLS_DIR, QU_MLDSA_DIR,
# QU_SLHDSA_DIR), or downloaded. All are pinned by hash, and none is built by its own CMake files.
include(FetchContent)
if(NOT DEFINED QU_MBEDTLS_DIR)
    set(QU_MBEDTLS_DIR "" CACHE PATH "An unpacked mbedTLS 3.6 (include/ and library/)")
endif()
if(NOT DEFINED QU_MLDSA_DIR)
    set(QU_MLDSA_DIR "" CACHE PATH "An unpacked mldsa-native (mldsa/)")
endif()
if(NOT DEFINED QU_SLHDSA_DIR)
    set(QU_SLHDSA_DIR "" CACHE PATH "An unpacked slhdsa-c")
endif()

function(qu_source out dir name url hash)
    if(NOT dir)
        FetchContent_Declare(${name} URL ${url} URL_HASH SHA256=${hash} SOURCE_SUBDIR none)
        FetchContent_MakeAvailable(${name})
        FetchContent_GetProperties(${name} SOURCE_DIR dir)
    endif()
    set(${out} "${dir}" PARENT_SCOPE)
endfunction()

qu_source(QU_MBEDTLS "${QU_MBEDTLS_DIR}" qu_mbedtls_source
    https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2
    bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b)
