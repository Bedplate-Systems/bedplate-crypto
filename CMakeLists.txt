cmake_minimum_required(VERSION 3.21)
project(BedplateCrypto VERSION 0.1.0 LANGUAGES C CXX)

include(GNUInstallDirs)
include(CTest)
include(CMakePackageConfigHelpers)

option(BP_INSTALL_STATIC "Install the static C ABI library" ON)
option(BP_INSTALL_SHARED "Install the shared C ABI library" ON)
if(NOT BP_INSTALL_STATIC AND NOT BP_INSTALL_SHARED)
    message(FATAL_ERROR "Enable at least one Bedplate Crypto library linkage")
endif()

find_program(CARGO cargo REQUIRED)
set(BP_TARGET "${CMAKE_BINARY_DIR}/cargo")
set(BP_RELEASE "${BP_TARGET}/release")
set(BP_NAME bedplate_crypto_ffi)
set(BP_STATIC "${BP_RELEASE}/${CMAKE_STATIC_LIBRARY_PREFIX}${BP_NAME}${CMAKE_STATIC_LIBRARY_SUFFIX}")
set(BP_SHARED "${BP_RELEASE}/${CMAKE_SHARED_LIBRARY_PREFIX}${BP_NAME}${CMAKE_SHARED_LIBRARY_SUFFIX}")
set(BP_IMPORT "")
if(MSVC)
    set(BP_IMPORT "${BP_SHARED}.lib")
elseif(WIN32)
    message(FATAL_ERROR "The Windows CMake package currently requires the Rust MSVC target")
endif()

add_custom_target(bp_native ALL
    COMMAND "${CARGO}" build --locked --release --package bedplate-crypto-ffi --target-dir "${BP_TARGET}"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    BYPRODUCTS "${BP_STATIC}" "${BP_SHARED}" ${BP_IMPORT}
    VERBATIM)

if(BP_INSTALL_STATIC)
    install(FILES "${BP_STATIC}" DESTINATION "${CMAKE_INSTALL_LIBDIR}")
endif()
if(BP_INSTALL_SHARED AND WIN32)
    install(FILES "${BP_SHARED}" DESTINATION "${CMAKE_INSTALL_BINDIR}")
    install(FILES "${BP_IMPORT}" DESTINATION "${CMAKE_INSTALL_LIBDIR}")
elseif(BP_INSTALL_SHARED)
    install(FILES "${BP_SHARED}" DESTINATION "${CMAKE_INSTALL_LIBDIR}")
endif()
install(DIRECTORY bindings/c/include/ bindings/cpp/include/ DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
set(BP_CMAKE_DIR "${CMAKE_INSTALL_LIBDIR}/cmake/BedplateCrypto" CACHE STRING "CMake package install directory")
configure_package_config_file(cmake/BedplateCryptoConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/BedplateCryptoConfig.cmake"
    INSTALL_DESTINATION "${BP_CMAKE_DIR}"
    PATH_VARS CMAKE_INSTALL_INCLUDEDIR CMAKE_INSTALL_LIBDIR CMAKE_INSTALL_BINDIR)
write_basic_package_version_file("${CMAKE_CURRENT_BINARY_DIR}/BedplateCryptoConfigVersion.cmake"
    COMPATIBILITY SameMinorVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/BedplateCryptoConfig.cmake"
              "${CMAKE_CURRENT_BINARY_DIR}/BedplateCryptoConfigVersion.cmake"
              cmake/BedplateNativeLibraries.cmake
    DESTINATION "${BP_CMAKE_DIR}")
if(BUILD_TESTING)
    add_library(bp_test_link SHARED IMPORTED)
    set_target_properties(bp_test_link PROPERTIES IMPORTED_LOCATION "${BP_SHARED}")
    if(WIN32)
        set_target_properties(bp_test_link PROPERTIES IMPORTED_IMPLIB "${BP_IMPORT}")
    endif()
    foreach(language IN ITEMS c cpp)
        add_executable(bp_test_${language} tests/interoperability/native.${language})
        add_dependencies(bp_test_${language} bp_native)
        target_include_directories(bp_test_${language} PRIVATE bindings/c/include bindings/cpp/include)
        target_link_libraries(bp_test_${language} PRIVATE bp_test_link)
        if(language STREQUAL "cpp")
            target_compile_features(bp_test_${language} PRIVATE cxx_std_17)
        endif()
        if(WIN32)
            add_custom_command(TARGET bp_test_${language} POST_BUILD
                COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${BP_SHARED}" "$<TARGET_FILE_DIR:bp_test_${language}>")
        endif()
        add_test(NAME sdk_${language} COMMAND bp_test_${language})
    endforeach()
endif()
