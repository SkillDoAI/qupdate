# https://best.openssf.org/Compiler-Hardening-Guides/, as far as this compiler knows them. For the crypto
# libraries too. A project that takes ours in sets its own flags, or QU_HARDEN=ON.
include(CheckCCompilerFlag)
include(CheckPIESupported)
check_pie_supported()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(MSVC)
    add_compile_options(/guard:cf /sdl)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS) # /sdl would refuse fopen and other standard C
    add_link_options(/guard:cf /CETCOMPAT)
else()
    foreach(flag -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -mbranch-protection=standard
            -ftrivial-auto-var-init=zero -fno-delete-null-pointer-checks -fno-strict-overflow -fno-strict-aliasing)
        string(MAKE_C_IDENTIFIER "qu_has${flag}" has)
        set(CMAKE_REQUIRED_FLAGS -Werror)
        check_c_compiler_flag(${flag} ${has})
        unset(CMAKE_REQUIRED_FLAGS)
        if(${has})
            add_compile_options(${flag})
        endif()
    endforeach()
    if(NOT "${CMAKE_C_FLAGS}" MATCHES "-fsanitize|_FORTIFY_SOURCE" AND NOT QU_BUILD_FUZZ
            AND (CMAKE_BUILD_TYPE OR CMAKE_CONFIGURATION_TYPES)) # (it does nothing without -O, and glibc warns)
        add_compile_options($<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE> $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3>)
    endif()
    if(NOT APPLE AND NOT WIN32)
        add_link_options(-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
    endif()
endif()
