cmake_minimum_required(VERSION 3.21)
project(BedplateCryptoConsumer LANGUAGES C CXX)
include(CTest)
find_package(BedplateCrypto 0.1 CONFIG REQUIRED)
foreach(language IN ITEMS c cpp)
    add_executable(consumer_${language} ../native.${language})
    target_link_libraries(consumer_${language} PRIVATE Bedplate::Crypto)
    if(WIN32 AND NOT BedplateCrypto_USE_STATIC_LIBS)
        add_custom_command(TARGET consumer_${language} POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:Bedplate::Crypto>" "$<TARGET_FILE_DIR:consumer_${language}>")
    endif()
    add_test(NAME consumer_${language} COMMAND consumer_${language})
endforeach()
