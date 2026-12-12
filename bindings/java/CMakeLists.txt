cmake_minimum_required(VERSION 3.21)
project(BedplateCryptoJni LANGUAGES C)
include(CTest)
find_package(Java 17 REQUIRED COMPONENTS Development)
find_package(JNI REQUIRED COMPONENTS JVM)
find_package(BedplateCrypto 0.1 CONFIG REQUIRED)

set(BP_JAVA "${CMAKE_CURRENT_SOURCE_DIR}/src/main/java/org/bedplate/crypto")
set(BP_GENERATED "${CMAKE_CURRENT_BINARY_DIR}/generated")
set(BP_CLASSES "${CMAKE_CURRENT_BINARY_DIR}/classes")
set(BP_HEADER "${BP_GENERATED}/org_bedplate_crypto_Native.h")
set(BP_JAR "${CMAKE_CURRENT_BINARY_DIR}/bedplate-crypto-0.1.0.jar")
add_custom_command(OUTPUT "${BP_HEADER}" "${BP_JAR}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${BP_GENERATED}" "${BP_CLASSES}"
    COMMAND "${Java_JAVAC_EXECUTABLE}" --release 17 -h "${BP_GENERATED}" -d "${BP_CLASSES}"
        "${BP_JAVA}/Native.java" "${BP_JAVA}/BedplateCrypto.java"
    COMMAND "${Java_JAR_EXECUTABLE}" --create --file "${BP_JAR}" -C "${BP_CLASSES}" .
    DEPENDS "${BP_JAVA}/Native.java" "${BP_JAVA}/BedplateCrypto.java" VERBATIM)
add_library(bedplate_crypto_jni SHARED src/main/c/bridge.c "${BP_HEADER}")
target_compile_features(bedplate_crypto_jni PRIVATE c_std_11)
target_include_directories(bedplate_crypto_jni PRIVATE "${BP_GENERATED}" ${JNI_INCLUDE_DIRS})
target_link_libraries(bedplate_crypto_jni PRIVATE Bedplate::Crypto)
if(WIN32 AND NOT BedplateCrypto_USE_STATIC_LIBS)
    add_custom_command(TARGET bedplate_crypto_jni POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different "$<TARGET_FILE:Bedplate::Crypto>"
            "$<TARGET_FILE_DIR:bedplate_crypto_jni>")
endif()

if(BUILD_TESTING)
    add_test(NAME bedplate_java COMMAND "${Java_JAVA_EXECUTABLE}"
        --enable-native-access=ALL-UNNAMED
        "-Djava.library.path=$<TARGET_FILE_DIR:bedplate_crypto_jni>" -cp "${BP_JAR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/test/Smoke.java")
    if(WIN32)
        set_tests_properties(bedplate_java PROPERTIES
            ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:$<TARGET_FILE_DIR:bedplate_crypto_jni>")
    endif()
endif()
