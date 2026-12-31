# The checking and signing sources again, once for each way they can be built
if(NOT QU_BUILD_TOOL)
    message(FATAL_ERROR "QU_BUILD_TESTS needs QU_BUILD_TOOL")
endif()
set(src ${PROJECT_SOURCE_DIR}/src)

function(qu_variant name crypto)
    # memory.c again: with QU_TEST_NOMEM the n-th allocation fails, in the tests only
    add_library(qu_${name} STATIC ${src}/check.c ${src}/release_file.c ${src}/sign.c ${src}/crypto_${crypto}.c ${src}/memory.c
        $<TARGET_OBJECTS:qu_mldsa> $<TARGET_OBJECTS:qu_slhdsa>)
    target_include_directories(qu_${name} PUBLIC ${PROJECT_SOURCE_DIR}/include)
    target_compile_definitions(qu_${name} PUBLIC QU_ALL_KINDS ${ARGN})
    target_link_libraries(qu_${name} PUBLIC qu_mbedtls $<$<BOOL:${WIN32}>:bcrypt>)
    if(crypto STREQUAL "openssl")
        target_link_libraries(qu_${name} PUBLIC OpenSSL::Crypto)
    endif()
    add_executable(test_check_${name} test_check.c)
    target_link_libraries(test_check_${name} PRIVATE qu_${name})
    if(crypto STREQUAL "openssl")
        target_compile_definitions(test_check_${name} PRIVATE QU_TEST_OPENSSL)
    endif()
    add_test(NAME check-${name} COMMAND test_check_${name})
    set_target_properties(qu_${name} test_check_${name} PROPERTIES C_STANDARD 11)
    target_compile_options(qu_${name} PRIVATE ${warnings})
    target_compile_options(test_check_${name} PRIVATE ${warnings})
endfunction()

find_package(Threads REQUIRED)
find_package(OpenSSL 3.5 QUIET)
set(cryptos small)
if(OpenSSL_FOUND)
    list(APPEND cryptos openssl)
else()
    message(STATUS "No OpenSSL 3.5 or later: not tested with it")
endif()
foreach(crypto IN LISTS cryptos)
    set(nomem)
    if(crypto STREQUAL "small")
        set(nomem QU_TEST_NOMEM)
    endif()
    qu_variant(${crypto} ${crypto} ${nomem})
    qu_variant(${crypto}_slhdsa ${crypto} ${nomem} QU_REQUIRE_SLHDSA_ONLY)
    qu_variant(${crypto}_mldsa87 ${crypto} ${nomem} QU_REQUIRE_MLDSA87_ONLY)
    qu_variant(${crypto}_later ${crypto} ${nomem} QU_TEST_KIND)
    qu_variant(${crypto}_later_slhdsa ${crypto} ${nomem} QU_TEST_KIND QU_REQUIRE_SLHDSA_ONLY)
    foreach(t test_vectors test_threads fuzz)
        add_executable(${t}_${crypto} ${t}.c)
        target_link_libraries(${t}_${crypto} PRIVATE qu_${crypto} Threads::Threads)
        target_compile_options(${t}_${crypto} PRIVATE ${warnings})
        set_target_properties(${t}_${crypto} PROPERTIES C_STANDARD 11)
    endforeach()
    add_test(NAME vectors-${crypto} COMMAND test_vectors_${crypto} mldsa mldsa_acvp.txt 15
        mldsa mldsa_openssl.txt 12 mldsa mldsa_edge.txt 1 slhdsa slhdsa_acvp.txt 14 slhdsa slhdsa_openssl.txt 12
        slhdsa-key slhdsa_keys.txt 10 WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    add_test(NAME threads-${crypto} COMMAND test_threads_${crypto})
    add_test(NAME fuzz-${crypto} COMMAND fuzz_${crypto} 20000)
endforeach()

# Programs as they were written for earlier versions, with today's library. With QU_WERROR a warning
# is an error, but not the one that something is given up
foreach(version 0_3)
    add_executable(old_${version} old/v${version}.c)
    target_link_libraries(old_${version} PRIVATE qupdate)
    if(QU_BUILD_FETCH)
        target_link_libraries(old_${version} PRIVATE qupdate_fetch)
        target_compile_definitions(old_${version} PRIVATE WITH_FETCH)
    endif()
    if(NOT MSVC)
        target_compile_options(old_${version} PRIVATE -Wall -Wextra $<$<BOOL:${QU_WERROR}>:-Werror>
            -Wno-deprecated-declarations)
    endif()
    set_target_properties(old_${version} PROPERTIES C_STANDARD 11)
    add_test(NAME old-${version} COMMAND old_${version} ${CMAKE_CURRENT_SOURCE_DIR}/golden)
endforeach()

add_custom_target(threads) # for `make threads`
foreach(crypto IN LISTS cryptos)
    add_dependencies(threads test_threads_${crypto})
endforeach()

add_executable(test_hash test_hash.c $<TARGET_OBJECTS:qu_slhdsa>)
target_include_directories(test_hash PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(test_hash PRIVATE qu_mbedtls)
target_compile_options(test_hash PRIVATE ${warnings})
set_target_properties(test_hash PROPERTIES C_STANDARD 11)
target_compile_definitions(test_hash PRIVATE QU_REQUIRE_SLHDSA_ONLY)
add_test(NAME hash COMMAND test_hash)

if(QU_BUILD_FUZZ)
    add_executable(guided guided.c)
    target_link_libraries(guided PRIVATE qu_small)
    target_compile_definitions(guided PRIVATE _GNU_SOURCE)
    target_link_options(guided PRIVATE -fsanitize=fuzzer)
    set_target_properties(guided PROPERTIES C_STANDARD 11)
endif()

# The projects below are built by the same compiler, with its options: CC="gcc -m32" makes 32-bit programs
# there too. They stop if it comes out otherwise.
set(same -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER} "-DCMAKE_C_FLAGS=${CMAKE_C_COMPILER_ARG1} ${CMAKE_C_FLAGS}"
    -DPOINTER=${CMAKE_SIZEOF_VOID_P})
if(DEFINED CMAKE_C_EXTENSIONS)
    list(APPEND same -DCMAKE_C_EXTENSIONS=${CMAKE_C_EXTENSIONS})
endif()

# In somebody else's project
set(leaks OFF flags settings QU_REQUIRE_SLHDSA_ONLY MBEDTLS_USER_CONFIG_FILE)
if(NOT MSVC)
    list(APPEND leaks config)
endif()
foreach(leak ${leaks})
    set(run --test-command embed)
    if(leak AND NOT leak MATCHES "^(flags|settings)$")
        set(run)
    endif()
    add_test(NAME embed-${leak} COMMAND ${CMAKE_CTEST_COMMAND} --build-and-test
        ${CMAKE_CURRENT_SOURCE_DIR}/embed ${CMAKE_CURRENT_BINARY_DIR}/embed-${leak}
        --build-generator ${CMAKE_GENERATOR} --build-options -DQU_DIR=${PROJECT_SOURCE_DIR} -DLEAK=${leak}
        -DQU_MBEDTLS_DIR=${QU_MBEDTLS} -DQU_MLDSA_DIR=${QU_MLDSA} -DQU_SLHDSA_DIR=${QU_SLHDSA} ${same} ${run})
endforeach()
set_tests_properties(embed-MBEDTLS_USER_CONFIG_FILE PROPERTIES PASS_REGULAR_EXPRESSION "would change the mbedTLS")
if(NOT MSVC)
    set_tests_properties(embed-config PROPERTIES PASS_REGULAR_EXPRESSION "MBEDTLS_CONFIG_FILE is somebody else's")
endif()
set_tests_properties(embed-QU_REQUIRE_SLHDSA_ONLY PROPERTIES PASS_REGULAR_EXPRESSION "QU_REQUIRE_MLDSA87_ONLY: one of them")

# Without the signing part, as in a program that only checks
foreach(crypto IN LISTS cryptos)
    foreach(policy ml-dsa-87+slh-dsa-sha2-128s ml-dsa-87 slh-dsa-sha2-128s)
        add_test(NAME verify-${crypto}-${policy} COMMAND ${CMAKE_CTEST_COMMAND} --build-and-test
            ${CMAKE_CURRENT_SOURCE_DIR}/verify ${CMAKE_CURRENT_BINARY_DIR}/verify-${crypto}-${policy}
            --build-generator ${CMAKE_GENERATOR} --build-options -DQU_DIR=${PROJECT_SOURCE_DIR}
            -DQU_CRYPTO=${crypto} -DQU_REQUIRE=${policy} -DQU_MBEDTLS_DIR=${QU_MBEDTLS} -DQU_MLDSA_DIR=${QU_MLDSA} -DQU_SLHDSA_DIR=${QU_SLHDSA}
            -DOPENSSL_INCLUDE_DIR=${OPENSSL_INCLUDE_DIR} -DOPENSSL_CRYPTO_LIBRARY=${OPENSSL_CRYPTO_LIBRARY}
            ${same}
            --test-command verify ${CMAKE_CURRENT_SOURCE_DIR}/golden ${policy})
    endforeach()
endforeach()

if(UNIX)
    add_test(NAME tool COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tool_test.sh $<TARGET_FILE:qupdate-tool>)
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND)
        separate_arguments(flags UNIX_COMMAND "${CMAKE_C_COMPILER_ARG1} ${CMAKE_C_FLAGS}")
        add_test(NAME must-check COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/must_check.py
            ${CMAKE_C_COMPILER} ${flags})
        add_test(NAME terminal COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/terminal_test.py
            $<TARGET_FILE:qupdate-tool> $<TARGET_FILE:qupdate-fault>)
        add_executable(qupdate-fault ${PROJECT_SOURCE_DIR}/tool/main.c) # its system calls fail: fault.h
        target_compile_options(qupdate-fault PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/fault.h -U_FORTIFY_SOURCE)
        target_link_libraries(qupdate-fault PRIVATE qupdate)
        set_target_properties(qupdate-fault PROPERTIES C_STANDARD 11)
        # And the library's: fault_lib.h
        add_executable(qupdate-deep ${PROJECT_SOURCE_DIR}/tool/main.c ${src}/check.c ${src}/release_file.c
            ${src}/sign.c ${src}/crypto_small.c $<TARGET_OBJECTS:qu_mldsa> $<TARGET_OBJECTS:qu_slhdsa>)
        target_compile_options(qupdate-deep PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/fault_lib.h -U_FORTIFY_SOURCE)
        target_link_libraries(qupdate-deep PRIVATE qu_mbedtls)
        target_include_directories(qupdate-deep PRIVATE ${PROJECT_SOURCE_DIR}/include)
        set_target_properties(qupdate-deep PROPERTIES C_STANDARD 11)
        set(deep_openssl)
        if(OpenSSL_FOUND)
            add_executable(qupdate-deep_openssl ${PROJECT_SOURCE_DIR}/tool/main.c ${src}/check.c ${src}/release_file.c
                ${src}/sign.c ${src}/crypto_openssl.c $<TARGET_OBJECTS:qu_mldsa> $<TARGET_OBJECTS:qu_slhdsa>)
            target_compile_options(qupdate-deep_openssl PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/fault_lib.h -U_FORTIFY_SOURCE)
            target_compile_definitions(qupdate-deep_openssl PRIVATE QU_FAULT_OPENSSL)
            target_link_libraries(qupdate-deep_openssl PRIVATE qu_mbedtls OpenSSL::Crypto)
            target_include_directories(qupdate-deep_openssl PRIVATE ${PROJECT_SOURCE_DIR}/include)
            set_target_properties(qupdate-deep_openssl PROPERTIES C_STANDARD 11)
            set(deep_openssl $<TARGET_FILE:qupdate-deep_openssl>)
        endif()
        add_executable(qupdate-nomem ${PROJECT_SOURCE_DIR}/tool/main.c nomem.c) # allocations fail in the library
        target_link_libraries(qupdate-nomem PRIVATE qu_small)
        target_include_directories(qupdate-nomem PRIVATE ${src})
        set_target_properties(qupdate-nomem PROPERTIES C_STANDARD 11)
        add_test(NAME faults COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/fault_test.py
            $<TARGET_FILE:qupdate-tool> $<TARGET_FILE:qupdate-fault> $<TARGET_FILE:qupdate-nomem>
            $<TARGET_FILE:qupdate-deep> ${deep_openssl})
        set_tests_properties(terminal PROPERTIES ENVIRONMENT ASAN_OPTIONS=detect_leaks=0:exitcode=99)
    endif()
endif()

if(QU_BUILD_FETCH)
    add_executable(fetch_fuzz fetch_fuzz.c)
    add_test(NAME fetch-fuzz COMMAND fetch_fuzz 200000)
    add_executable(fetch_unit fetch_unit.c)
    target_link_libraries(fetch_unit PRIVATE qu_mbedtls)
    target_include_directories(fetch_unit PRIVATE ${PROJECT_SOURCE_DIR}/include)
    set_target_properties(fetch_unit PROPERTIES C_STANDARD 11)
    add_test(NAME fetch-unit COMMAND fetch_unit)
    add_executable(sign_unit sign_unit.c)
    target_link_libraries(sign_unit PRIVATE qupdate qu_mbedtls)
    target_include_directories(sign_unit PRIVATE ${PROJECT_SOURCE_DIR}/include)
    set_target_properties(sign_unit PROPERTIES C_STANDARD 11)
    add_test(NAME sign-unit COMMAND sign_unit)
    # May reach this machine's own addresses: for fetch_test.py
    add_executable(qupdate-fetch-test ${PROJECT_SOURCE_DIR}/tool/fetch_main.c ${src}/fetch.c)
    target_compile_definitions(qupdate-fetch-test PRIVATE QU_FETCH_TEST)
    target_link_libraries(qupdate-fetch-test PRIVATE qu_mbedtls)
    target_include_directories(qupdate-fetch-test PRIVATE ${PROJECT_SOURCE_DIR}/include)
    add_executable(fetch_twice fetch_twice.c)
    target_link_libraries(fetch_twice PRIVATE qupdate_fetch)
    set_target_properties(fetch_twice PROPERTIES C_STANDARD 11)
    add_executable(fetch_release fetch_release.c)
    target_link_libraries(fetch_release PRIVATE qupdate_fetch)
    target_compile_options(fetch_release PRIVATE ${warnings})
    add_executable(fetch_release-fault fetch_release.c)
    target_compile_options(fetch_release-fault PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/fault.h -U_FORTIFY_SOURCE)
    target_link_libraries(fetch_release-fault PRIVATE qupdate_fetch)
    add_executable(fetch_release-stuck fetch_release.c) # its name lookup doesn't end
    target_compile_definitions(fetch_release-stuck PRIVATE STUCK)
    target_link_libraries(fetch_release-stuck PRIVATE qupdate_fetch)
    set_target_properties(fetch_release fetch_release-fault fetch_release-stuck PROPERTIES C_STANDARD 11)
    # (Not the target qupdate_fetch, which brings its own qupdate: the one to test is qu_${crypto})
    set(fetch_only $<TARGET_FILE:qupdate_fetch>)
    set(updaters)
    foreach(crypto IN LISTS cryptos) # a program that updates itself, with each crypto library
        add_executable(updater_${crypto} updater.c)
        target_link_libraries(updater_${crypto} PRIVATE ${fetch_only} qu_${crypto})
        target_compile_options(updater_${crypto} PRIVATE ${warnings})
        set_target_properties(updater_${crypto} PROPERTIES C_STANDARD 11)
        add_executable(updater_${crypto}-fault updater.c) # its own calls fail, not the libraries': fault.h
        target_compile_options(updater_${crypto}-fault PRIVATE
            -include ${CMAKE_CURRENT_SOURCE_DIR}/fault.h -U_FORTIFY_SOURCE)
        target_link_libraries(updater_${crypto}-fault PRIVATE ${fetch_only} qu_${crypto})
        set_target_properties(updater_${crypto}-fault PROPERTIES C_STANDARD 11)
        add_dependencies(updater_${crypto} qupdate_fetch)
        add_dependencies(updater_${crypto}-fault qupdate_fetch)
        list(APPEND updaters $<TARGET_FILE:updater_${crypto}>) # (the test finds the other one beside it)
    endforeach()
    # The same as qupdate-fetch-test, and its system calls fail
    add_executable(qupdate-fetch-fault ${PROJECT_SOURCE_DIR}/tool/fetch_main.c ${src}/fetch.c)
    target_compile_definitions(qupdate-fetch-fault PRIVATE QU_FETCH_TEST)
    target_compile_options(qupdate-fetch-fault PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/fault_lib.h -U_FORTIFY_SOURCE)
    target_link_libraries(qupdate-fetch-fault PRIVATE qu_mbedtls)
    target_include_directories(qupdate-fetch-fault PRIVATE ${PROJECT_SOURCE_DIR}/include)
    set_target_properties(fetch_fuzz qupdate-fetch-test qupdate-fetch-fault PROPERTIES C_STANDARD 11)
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND AND QU_BUILD_EXAMPLES AND QU_CRYPTO STREQUAL "small") # the README's quick start, word for word
        add_test(NAME readme COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/readme_test.py
            ${PROJECT_SOURCE_DIR} ${PROJECT_BINARY_DIR} ${QU_MBEDTLS} ${QU_MLDSA} ${QU_SLHDSA} ${same})
    endif()
    if(Python3_FOUND AND NOT QU_FETCH_NO_CERTIFICATE_CHECK)
        add_test(NAME fetch-local COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/fetch_local_test.py
            $<TARGET_FILE:qupdate-fetch-test> $<TARGET_FILE:qupdate-fetch-fault>
            $<TARGET_FILE:fetch_twice> $<TARGET_FILE:fetch_release> $<TARGET_FILE:qupdate-tool> ${updaters})
        set_tests_properties(fetch-local PROPERTIES SKIP_RETURN_CODE 77 ENVIRONMENT "QU_REQUIRE=${QU_REQUIRE}")
    endif()
    if(QU_FETCH_NO_CERTIFICATE_CHECK) # it must say so, and not pretend to use a list of authorities
        # (a test with an expression passes with any exit code)
        add_test(NAME no-certificates COMMAND sh -c "\"$1\" --out x --max 1 --ca-file x https://x.invalid/ 2>said
            [ $? = 1 ] && [ $(grep -c 'ccept any server' said) = 2 ]" sh $<TARGET_FILE:qupdate-fetch>)
    endif()
endif()
