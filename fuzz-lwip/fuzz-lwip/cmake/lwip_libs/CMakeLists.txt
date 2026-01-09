cmake_minimum_required(VERSION 3.10)
project(lwip_libs_only C CXX)

# lwIP root directory
set(LWIP_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../third_party_lwip)
set(LWIP_CONTRIB_DIR ${LWIP_DIR}/contrib)

# Define necessary variables before including Filelists
set(LWIP_INCLUDE_DIRS
    "${LWIP_DIR}/src/include"
    "${LWIP_DIR}/contrib"
    "${LWIP_DIR}/contrib/ports/unix/port/include"
    "${LWIP_DIR}/contrib/ports/unix/lib"
)

# Include lwIP file lists
include(${LWIP_DIR}/src/Filelists.cmake)
include(${LWIP_DIR}/contrib/Filelists.cmake)
# Include unix port file lists
include(${LWIP_DIR}/contrib/ports/unix/Filelists.cmake)

# Define libraries to build
# We want static libraries that we can link against our fuzz driver
# lwipcore: Core lwIP library
# lwipallapps: All lwIP applications (httpd, snmp, etc.)
# lwipcontribportunix: Unix port specific code

# These targets are defined in the included Filelists.cmake files,
# but we need to ensure they have the correct include directories and compile definitions.

# Apply include directories to all lwIP targets
foreach(target lwipcore lwipallapps lwipcontribportunix)
    if(TARGET ${target})
        target_include_directories(${target} PUBLIC ${LWIP_INCLUDE_DIRS})
        # Add any necessary definitions
        target_compile_definitions(${target} PUBLIC LWIP_DEBUG=1)
        # Assuming we might need this if not set by command line
        # target_compile_definitions(${target} PUBLIC LWIP_ENABLE_DISTRIBUTED_NET=0) 
    endif()
endforeach()
