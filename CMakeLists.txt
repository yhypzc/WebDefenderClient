cmake_minimum_required(VERSION 4.2)
project(WebDefenderClient)

set(CMAKE_CXX_STANDARD 26)

add_executable(WebDefenderClient
        main.cpp
        PcapParser.cpp
        PcapParser.h
        UrlCheckClient.cpp
        UrlCheckClient.h
        Logger.cpp
        Logger.h
        Config.cpp
        Config.h
        UrlUtils.cpp
        UrlUtils.h
        UrlCheckResult.cpp
        UrlCheckResult.h
        HostsManager.cpp
        HostsManager.h
        CacheDatabaseManager.cpp
        CacheDatabaseManager.h
        UrlPolicyManager.cpp
        UrlPolicyManager.h
)

target_link_libraries(WebDefenderClient dl)

add_executable(RestoreHosts
        tools/RestoreHosts.cpp
)

add_executable(ClearCacheDatabase
        tools/ClearCacheDatabase.cpp
)

add_executable(WebDefenderWatchdog
        tools/WebDefenderWatchdog.cpp
)

set(RELEASE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/cmake-build-debug-ndk/release)

add_custom_command(TARGET WebDefenderClient POST_BUILD
        COMMENT "Copying release files..."
        COMMAND ${CMAKE_COMMAND} -E make_directory
        ${RELEASE_DIR}/tcpdump
        COMMAND ${CMAKE_COMMAND} -E make_directory
        ${RELEASE_DIR}/config
        COMMAND ${CMAKE_COMMAND} -E make_directory
        ${RELEASE_DIR}/database
        COMMAND ${CMAKE_COMMAND} -E make_directory
        ${RELEASE_DIR}/tools
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${CMAKE_CURRENT_SOURCE_DIR}/tcpdump/tcpdump
        ${RELEASE_DIR}/tcpdump/
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${CMAKE_CURRENT_SOURCE_DIR}/config/config.ini
        ${RELEASE_DIR}/config/
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:WebDefenderClient>
        ${RELEASE_DIR}/
)

add_custom_command(TARGET RestoreHosts POST_BUILD
        COMMENT "Copying restore hosts tool..."
        COMMAND ${CMAKE_COMMAND} -E make_directory
        ${RELEASE_DIR}/tools
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:RestoreHosts>
        ${RELEASE_DIR}/tools/
)

add_custom_command(TARGET ClearCacheDatabase POST_BUILD
        COMMENT "Copying clear cache database tool..."
        COMMAND ${CMAKE_COMMAND} -E make_directory
        ${RELEASE_DIR}/tools
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:ClearCacheDatabase>
        ${RELEASE_DIR}/tools/
)

add_custom_command(TARGET WebDefenderWatchdog POST_BUILD
        COMMENT "Copying watchdog tool..."
        COMMAND ${CMAKE_COMMAND} -E make_directory
        ${RELEASE_DIR}/tools
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:WebDefenderWatchdog>
        ${RELEASE_DIR}/tools/
)
