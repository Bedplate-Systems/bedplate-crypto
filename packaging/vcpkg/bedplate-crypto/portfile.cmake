if(NOT HOST_TRIPLET MATCHES "^${VCPKG_TARGET_ARCHITECTURE}-" OR
   (VCPKG_TARGET_IS_WINDOWS AND NOT CMAKE_HOST_WIN32) OR
   (VCPKG_TARGET_IS_LINUX AND NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux") OR
   (VCPKG_TARGET_IS_OSX AND NOT CMAKE_HOST_APPLE))
    message(FATAL_ERROR "Bedplate Crypto requires a native vcpkg target")
endif()
if(VCPKG_TARGET_IS_WINDOWS AND NOT VCPKG_CRT_LINKAGE STREQUAL "dynamic")
    message(FATAL_ERROR "Bedplate Crypto requires the dynamic C runtime on Windows")
endif()

if(DEFINED ENV{BP_RUST_BIN})
    vcpkg_add_to_path(PREPEND "$ENV{BP_RUST_BIN}")
endif()

get_filename_component(source "${CURRENT_PORT_DIR}/../../.." ABSOLUTE)
# The installed C ABI uses the optimized Rust build in every consumer configuration.
set(VCPKG_BUILD_TYPE release)
set(VCPKG_POLICY_MISMATCHED_NUMBER_OF_BINARIES enabled)
set(shared OFF)
set(static OFF)
if(VCPKG_LIBRARY_LINKAGE STREQUAL "dynamic")
    set(shared ON)
else()
    set(static ON)
endif()
vcpkg_cmake_configure(SOURCE_PATH "${source}" OPTIONS
    -DBUILD_TESTING=OFF
    -DBP_INSTALL_SHARED=${shared}
    -DBP_INSTALL_STATIC=${static}
    -DBP_CMAKE_DIR=share/bedplatecrypto)
vcpkg_cmake_install()
file(INSTALL "${CURRENT_PORT_DIR}/usage" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
vcpkg_install_copyright(FILE_LIST "${source}/LICENSE-MIT" "${source}/LICENSE-APACHE")
