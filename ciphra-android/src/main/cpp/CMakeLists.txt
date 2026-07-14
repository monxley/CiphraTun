cmake_minimum_required(VERSION 3.22.1)
project(ciphrajni C)

# libciphra.so is the Ciphra engine (crates/ciphra-ffi in the Ciphra repo)
# cross-compiled for Android by scripts/build-ciphra-android.sh, which drops
# one .so per ABI into src/main/jniLibs/<ABI>/.
set(JNILIBS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs/${ANDROID_ABI})

add_library(ciphra SHARED IMPORTED)
set_target_properties(ciphra PROPERTIES
    IMPORTED_LOCATION ${JNILIBS_DIR}/libciphra.so)

add_library(ciphrajni SHARED ciphra_jni.c)
target_include_directories(ciphrajni PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(ciphrajni ciphra log)
