cmake_minimum_required(VERSION 3.20)
project(KnOfflineModel LANGUAGES C CXX)

if(NOT WIN32 OR NOT MSVC OR NOT MSVC_CXX_ARCHITECTURE_ID STREQUAL "x64")
    message(FATAL_ERROR "KnOfflineModel requires a Windows x64 MSVC build")
endif()
set(KN_LLAMA_SOURCE "" CACHE PATH "Local llama.cpp v1.1.1 checkout")
find_package(Git REQUIRED)
execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${KN_LLAMA_SOURCE}" rev-parse HEAD
    OUTPUT_VARIABLE llama_revision OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
if(NOT llama_revision STREQUAL "1579b02545274244eb159d204218d8dfab37baf0")
    message(FATAL_ERROR "Use the llama.cpp revision documented for this worker")
endif()
execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${KN_LLAMA_SOURCE}" status --porcelain --untracked-files=normal
    OUTPUT_VARIABLE llama_changes OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
if(llama_changes)
    message(FATAL_ERROR "Build the worker from a clean llama.cpp checkout")
endif()

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(GGML_CPU ON CACHE BOOL "" FORCE)
foreach(option IN ITEMS BUILD_SHARED_LIBS GGML_BACKEND_DL GGML_NATIVE GGML_OPENMP GGML_RPC
        GGML_BLAS GGML_CANN GGML_CUDA GGML_ET GGML_HEXAGON GGML_HIP GGML_HRX GGML_METAL
        GGML_MUSA GGML_OPENCL GGML_OPENVINO GGML_SYCL GGML_VIRTGPU GGML_VULKAN GGML_WEBGPU GGML_ZDNN GGML_ZENDNN
        LLAMA_OPENSSL LLAMA_BUILD_COMMON LLAMA_BUILD_TESTS LLAMA_BUILD_TOOLS
        LLAMA_BUILD_EXAMPLES LLAMA_BUILD_SERVER LLAMA_BUILD_APP)
    set(${option} OFF CACHE BOOL "" FORCE)
endforeach()
add_subdirectory("${KN_LLAMA_SOURCE}" llama EXCLUDE_FROM_ALL)
add_executable(KnOfflineModel Worker.cpp ../ParserWorkerProcess.cpp)
add_executable(KnOfflineModelProbe EXCLUDE_FROM_ALL ../../tools/offline-model-probe.cpp ../ParserWorkerProcess.cpp)
foreach(target IN ITEMS KnOfflineModel KnOfflineModelProbe)
    target_compile_features(${target} PRIVATE cxx_std_17)
    target_compile_definitions(${target} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
endforeach()
target_link_libraries(KnOfflineModel PRIVATE llama)
