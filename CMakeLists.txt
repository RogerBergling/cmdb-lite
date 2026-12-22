cmake_minimum_required(VERSION 3.20)

if(POLICY CMP0135)
  cmake_policy(SET CMP0135 NEW)
endif()

project(cmdb-lite
  VERSION 0.8.3
  DESCRIPTION "Local-first encrypted Configuration Management Database"
  LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(MSVC AND DEFINED VCPKG_TARGET_TRIPLET AND
   VCPKG_TARGET_TRIPLET MATCHES "static")
  set(CMAKE_MSVC_RUNTIME_LIBRARY
    "MultiThreaded$<$<CONFIG:Debug>:Debug>" CACHE STRING "" FORCE)
endif()

include(GNUInstallDirs)
include(CTest)

option(CMDB_BUILD_UI "Build the desktop webview application" ON)
option(CMDB_BUILD_SERVER "Build cmdb-server and cmdb-rpc on Linux" ON)
option(CMDB_SERVER_DEMO "Build cmdb-server with demo-only login behavior" OFF)
# Keep the demo switch out of production packages unless explicitly requested.
mark_as_advanced(CMDB_SERVER_DEMO)
option(CMDB_BUILD_AGENT "Build the cmdb-agent application inventory service" OFF)
option(CMDB_BUILD_TESTS "Build the test suite" ${BUILD_TESTING})
option(CMDB_ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(CMDB_WERROR "Treat compiler warnings as errors" OFF)
option(CMDB_FETCH_WEBVIEW "Fetch the pinned webview dependency" ON)
set(CMDB_WEBVIEW_SOURCE_DIR "" CACHE PATH
  "Use a local webview source tree instead of downloading it")
option(CMDB_BUILD_FUZZERS "Build libFuzzer targets (Clang only)" OFF)
set(CMDB_PACKAGE_VARIANT "" CACHE STRING
  "Optional suffix for Linux package filenames, e.g. fedora")
option(CMDB_STATIC_CRYPTO
  "Link SQLCipher and libsodium statically on Unix when available" ON)

# Build identity shown by the client and server. Override the cache values for
# official/CI builds; otherwise infer a useful local build number and commit.
set(CMDB_BUILD_NUMBER "" CACHE STRING
  "Build number shown in the client (CI run number or git commit count)")
set(CMDB_BUILD_COMMIT "" CACHE STRING
  "Build commit shown in the client (defaults to short git HEAD)")
if(NOT CMDB_BUILD_NUMBER)
  if(DEFINED ENV{GITHUB_RUN_NUMBER} AND NOT "$ENV{GITHUB_RUN_NUMBER}" STREQUAL "")
    set(CMDB_BUILD_NUMBER "$ENV{GITHUB_RUN_NUMBER}")
  else()
    find_package(Git QUIET)
    if(GIT_EXECUTABLE)
      execute_process(
        COMMAND "${GIT_EXECUTABLE}" rev-list --count HEAD
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        OUTPUT_VARIABLE _cmdb_git_count
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
      if(_cmdb_git_count MATCHES "^[0-9]+$")
        set(CMDB_BUILD_NUMBER "${_cmdb_git_count}")
      endif()
    endif()
  endif()
  if(NOT CMDB_BUILD_NUMBER)
    set(CMDB_BUILD_NUMBER "dev")
  endif()
endif()
if(NOT CMDB_BUILD_COMMIT)
  if(DEFINED ENV{GITHUB_SHA} AND NOT "$ENV{GITHUB_SHA}" STREQUAL "")
    string(SUBSTRING "$ENV{GITHUB_SHA}" 0 12 CMDB_BUILD_COMMIT)
  else()
    find_package(Git QUIET)
    if(GIT_EXECUTABLE)
      execute_process(
        COMMAND "${GIT_EXECUTABLE}" rev-parse --short=12 HEAD
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        OUTPUT_VARIABLE _cmdb_git_commit
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
      if(_cmdb_git_commit MATCHES "^[0-9a-fA-F]+$")
        set(CMDB_BUILD_COMMIT "${_cmdb_git_commit}")
      endif()
    endif()
  endif()
  if(NOT CMDB_BUILD_COMMIT)
    set(CMDB_BUILD_COMMIT "unknown")
  endif()
endif()
string(TIMESTAMP CMDB_BUILD_DATE "%Y-%m-%dT%H:%M:%SZ" UTC)
if(CMAKE_BUILD_TYPE)
  set(CMDB_BUILD_CONFIG "${CMAKE_BUILD_TYPE}")
else()
  set(CMDB_BUILD_CONFIG "multi")
endif()
set(CMDB_BUILD_TARGET "${CMAKE_SYSTEM_NAME}/${CMAKE_SYSTEM_PROCESSOR}")
set(CMDB_SERVER_LDFLAGS
  "-X main.version=${PROJECT_VERSION} -X main.buildNumber=${CMDB_BUILD_NUMBER} -X main.buildCommit=${CMDB_BUILD_COMMIT} -X main.buildDate=${CMDB_BUILD_DATE} -X main.buildTarget=${CMDB_BUILD_TARGET} -X main.buildType=${CMDB_BUILD_CONFIG}")
set(CMDB_AGENT_LDFLAGS
  "-X main.version=${PROJECT_VERSION} -X main.buildNumber=${CMDB_BUILD_NUMBER} -X main.buildCommit=${CMDB_BUILD_COMMIT} -X main.buildDate=${CMDB_BUILD_DATE} -X main.buildTarget=${CMDB_BUILD_TARGET} -X main.buildType=${CMDB_BUILD_CONFIG}")

set(CMDB_STATIC_CRYPTO_LINKED OFF)

if(MSVC)
  set(CMDB_WARNINGS /W4)
  if(CMDB_WERROR)
    list(APPEND CMDB_WARNINGS /WX)
  endif()
else()
  set(CMDB_WARNINGS
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wformat=2
    -Wstrict-prototypes
    -Wmissing-prototypes
    -Wcast-qual
    -Wwrite-strings
    -Wundef
    -Wvla
    -Wpointer-arith
    -Wcast-align
    -Wstrict-aliasing=2)
  if(CMDB_WERROR)
    list(APPEND CMDB_WARNINGS -Werror)
  endif()
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(
    -fstack-protector-strong
    -fno-common)
  if(UNIX)
    add_link_options(-Wl,-z,relro -Wl,-z,now)
  endif()
  if(CMAKE_BUILD_TYPE STREQUAL "Release")
    add_compile_options(
      -O2
      -D_FORTIFY_SOURCE=3
      -fstack-clash-protection)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i[3-6]86")
      add_compile_options(-fcf-protection=full)
    endif()
  endif()
  if(CMDB_ENABLE_ASAN)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
  endif()
endif()

if(MSVC)
  add_compile_options(/W4 /GS /guard:cf /sdl)
  add_link_options(/guard:cf /DYNAMICBASE /NXCOMPAT)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

if(WIN32)
  find_package(sqlcipher CONFIG REQUIRED)
  find_package(unofficial-sodium CONFIG REQUIRED)
  find_package(expat CONFIG REQUIRED)
  set(CMDB_CRYPTO_LIBS
    sqlcipher::sqlcipher
    unofficial-sodium::sodium
    advapi32
    bcrypt
    crypt32
    ws2_32)
  set(CMDB_EXPAT_LIBS expat::expat)
else()
  find_package(PkgConfig REQUIRED)
  find_package(Threads REQUIRED)
  find_package(ZLIB REQUIRED)
  find_package(EXPAT REQUIRED)
  set(CMDB_EXPAT_LIBS EXPAT::EXPAT)
  pkg_check_modules(SQLCIPHER REQUIRED IMPORTED_TARGET sqlcipher)
  pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
  set(CMDB_CRYPTO_LIBS
    PkgConfig::SQLCIPHER
    PkgConfig::SODIUM)
  set(CMDB_CRYPTO_INCLUDE_DIRS
    ${SQLCIPHER_INCLUDE_DIRS}
    ${SODIUM_INCLUDE_DIRS})

  if(CMDB_STATIC_CRYPTO)
    find_file(CMDB_SQLCIPHER_STATIC
      NAMES libsqlcipher.a
      PATHS ${SQLCIPHER_LIBRARY_DIRS}
      NO_DEFAULT_PATH)
    find_file(CMDB_SODIUM_STATIC
      NAMES libsodium.a
      PATHS ${SODIUM_LIBRARY_DIRS}
      NO_DEFAULT_PATH)
    find_file(CMDB_CRYPTO_SHARED
      NAMES libcrypto.so.3 libcrypto.so
      PATHS ${SQLCIPHER_LIBRARY_DIRS}
      NO_DEFAULT_PATH)
    if(CMDB_SQLCIPHER_STATIC AND CMDB_SODIUM_STATIC AND CMDB_CRYPTO_SHARED)
      set(CMDB_CRYPTO_LIBS
        ${CMDB_SQLCIPHER_STATIC}
        ${CMDB_SODIUM_STATIC}
        ${CMDB_CRYPTO_SHARED}
        ZLIB::ZLIB
        Threads::Threads
        ${CMAKE_DL_LIBS}
        m)
      set(CMDB_STATIC_CRYPTO_LINKED ON)
      message(STATUS "Linking SQLCipher/libsodium statically")
    else()
      message(STATUS
        "Static SQLCipher/libsodium libraries not found; using shared libraries")
    endif()
  endif()
endif()

add_library(cjson STATIC
  third_party/cjson/cJSON.c)
target_include_directories(cjson PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/third_party/cjson)
set_target_properties(cjson PROPERTIES
  C_STANDARD 99
  POSITION_INDEPENDENT_CODE ON)

add_library(cmdb_core STATIC
  src/core/agents.c
  src/core/app.c
  src/core/api.c
  src/core/audit.c
  src/core/categories.c
  src/core/ci.c
  src/core/containers.c
  src/core/crypto.c
  src/core/cve.c
  src/core/cve_vex.c
  src/core/db.c
  src/core/diagram.c
  src/core/drawio.c
  src/core/error.c
  src/core/export.c
  src/core/graph.c
  src/core/import.c
  src/core/ipam.c
  src/core/json_util.c
  src/core/meta.c
  src/core/pdf.c
  src/core/relationships.c
  src/core/scan.c
  src/core/scan_manager.c
  src/core/scan_store.c
  src/core/sbom.c
  src/core/schema.c
  src/core/settings.c
  src/core/types.c
  src/core/util.c
  src/core/uuid.c)

target_include_directories(cmdb_core PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${CMDB_CRYPTO_INCLUDE_DIRS})
# `<sqlcipher/sqlite3.h>` must resolve for both the Debian layout
# (/usr/include/sqlcipher/sqlite3.h) and custom prefixes.
foreach(_sqlcipher_include ${SQLCIPHER_INCLUDE_DIRS})
  get_filename_component(_sqlcipher_parent "${_sqlcipher_include}" DIRECTORY)
  target_include_directories(cmdb_core PUBLIC "${_sqlcipher_parent}")
endforeach()
if(TARGET sqlcipher::sqlcipher)
  get_target_property(_sqlcipher_target_includes
    sqlcipher::sqlcipher INTERFACE_INCLUDE_DIRECTORIES)
  if(_sqlcipher_target_includes)
    foreach(_sqlcipher_include ${_sqlcipher_target_includes})
      if(IS_ABSOLUTE "${_sqlcipher_include}" AND
         NOT "${_sqlcipher_include}" MATCHES "\\$<")
        get_filename_component(_sqlcipher_parent
          "${_sqlcipher_include}" DIRECTORY)
        target_include_directories(cmdb_core PUBLIC "${_sqlcipher_parent}")
      endif()
    endforeach()
  endif()
endif()
set_target_properties(cmdb_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_options(cmdb_core PRIVATE ${CMDB_WARNINGS})
target_compile_definitions(cmdb_core PRIVATE
  CMDB_VERSION="${PROJECT_VERSION}"
  CMDB_BUILD_NUMBER="${CMDB_BUILD_NUMBER}"
  CMDB_BUILD_COMMIT="${CMDB_BUILD_COMMIT}"
  CMDB_BUILD_DATE="${CMDB_BUILD_DATE}"
  CMDB_BUILD_TARGET="${CMDB_BUILD_TARGET}"
  CMDB_BUILD_CONFIG="${CMDB_BUILD_CONFIG}")
target_compile_definitions(cmdb_core PUBLIC SQLITE_HAS_CODEC)
target_link_libraries(cmdb_core PUBLIC
  ${CMDB_CRYPTO_LIBS}
  ${CMDB_EXPAT_LIBS}
  cjson)
if(NOT WIN32)
  target_link_libraries(cmdb_core PUBLIC Threads::Threads)
endif()

if(NOT WIN32)
  target_compile_definitions(cmdb_core PRIVATE _POSIX_C_SOURCE=200809L)
endif()

if(CMDB_BUILD_UI)
  enable_language(CXX)
  if(WIN32)
    enable_language(RC)
  endif()
  if(CMDB_WEBVIEW_SOURCE_DIR OR CMDB_FETCH_WEBVIEW)
    set(WEBVIEW_BUILD ON CACHE BOOL "" FORCE)
    set(WEBVIEW_BUILD_DOCS OFF CACHE BOOL "" FORCE)
    set(WEBVIEW_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(WEBVIEW_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(WEBVIEW_BUILD_SHARED_LIBRARY OFF CACHE BOOL "" FORCE)
    set(WEBVIEW_BUILD_STATIC_LIBRARY ON CACHE BOOL "" FORCE)
    set(WEBVIEW_INSTALL_TARGETS OFF CACHE BOOL "" FORCE)
    set(WEBVIEW_INSTALL_DOCS OFF CACHE BOOL "" FORCE)
    set(WEBVIEW_ENABLE_CHECKS OFF CACHE BOOL "" FORCE)
    set(WEBVIEW_ENABLE_PACKAGING OFF CACHE BOOL "" FORCE)
    set(WEBVIEW_IS_CI OFF CACHE BOOL "" FORCE)
    set(WEBVIEW_WEBKITGTK_API "4.1" CACHE STRING "" FORCE)
    if(WIN32 AND CMAKE_MSVC_RUNTIME_LIBRARY MATCHES "MultiThreaded")
      set(WEBVIEW_USE_STATIC_MSVC_RUNTIME ON CACHE BOOL "" FORCE)
    endif()
    if(CMDB_WEBVIEW_SOURCE_DIR)
      add_subdirectory("${CMDB_WEBVIEW_SOURCE_DIR}"
        "${CMAKE_CURRENT_BINARY_DIR}/webview")
    else()
      include(FetchContent)
      # Pinned to the 0.12.0 release commit; update deliberately.
      FetchContent_Declare(webview
        URL https://github.com/webview/webview/archive/3ab4b5d722438fc8a13e6ca830c5e2372d19a01d.tar.gz
        URL_HASH SHA256=3668dca249ce182803fe886c9c9e8e27d2c278a52a647198b947ed9d415019d5)
      FetchContent_MakeAvailable(webview)
    endif()
  elseif(NOT TARGET webview::core_static)
    message(FATAL_ERROR
      "CMDB_FETCH_WEBVIEW=OFF requires an existing webview::core_static target")
  endif()

  add_executable(cmdb
    src/ui/main.c
    src/ui/ui_common.c
    src/web_bundle.c)
  # Keep the native/GTK/webview shell warning-clean without making third-party
  # system-header warnings fatal.
  set(CMDB_UI_WARNINGS ${CMDB_WARNINGS})
  list(REMOVE_ITEM CMDB_UI_WARNINGS -Werror /WX)
  target_compile_options(cmdb PRIVATE ${CMDB_UI_WARNINGS})
  target_compile_definitions(cmdb PRIVATE
    CMDB_VERSION="${PROJECT_VERSION}"
    CMDB_WEB_DIR="${CMAKE_CURRENT_SOURCE_DIR}/src/web"
    CMDB_INSTALL_WEB_DIR="${CMAKE_INSTALL_FULL_DATADIR}/cmdb-lite/web")
  target_link_libraries(cmdb PRIVATE cmdb_core)
  set_target_properties(cmdb PROPERTIES LINKER_LANGUAGE CXX)

  if(WIN32)
    configure_file(
      packaging/windows/cmdb-lite.rc.in
      ${CMAKE_CURRENT_BINARY_DIR}/cmdb-lite.rc
      @ONLY)
    configure_file(
      packaging/windows/cmdb-lite.ico
      ${CMAKE_CURRENT_BINARY_DIR}/cmdb-lite.ico
      COPYONLY)
    target_sources(cmdb PRIVATE
      src/ui/platform_dialog_win32.c
      ${CMAKE_CURRENT_BINARY_DIR}/cmdb-lite.rc)
    set_target_properties(cmdb PROPERTIES WIN32_EXECUTABLE ON)
    target_link_libraries(cmdb PRIVATE
      webview::core_static
      comdlg32
      ole32
      shell32
      shlwapi
      user32
      version)
  else()
    pkg_check_modules(GTK3 REQUIRED IMPORTED_TARGET gtk+-3.0)
    target_sources(cmdb PRIVATE src/ui/platform_dialog_gtk.c)
    target_link_libraries(cmdb PRIVATE
      webview::core_static
      PkgConfig::GTK3
      dl)
  endif()

  if(WIN32)
    install(TARGETS cmdb RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  else()
    install(TARGETS cmdb RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES packaging/cmdb-lite.desktop
      DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
    install(FILES packaging/icons/cmdb-lite.png
      DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/256x256/apps
      RENAME cmdb-lite.png)
  endif()
endif()

# Documentation and notices are useful for both desktop and server packages.
install(FILES README.md LICENSE SECURITY.md THIRD_PARTY_NOTICES.md
  DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(DIRECTORY docs/
  DESTINATION ${CMAKE_INSTALL_DOCDIR}/docs
  FILES_MATCHING PATTERN "*.md")
# Keep license notices outside share/doc: the Flatpak cleanup removes
# share/doc, but redistributed binaries still need their notices.
install(FILES LICENSE THIRD_PARTY_NOTICES.md
  DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/cmdb-lite)

if(NOT WIN32 AND (CMDB_BUILD_UI OR CMDB_BUILD_SERVER))
  install(DIRECTORY src/web/
    DESTINATION ${CMAKE_INSTALL_DATADIR}/cmdb-lite/web
    FILES_MATCHING PATTERN "index.html" PATTERN "app.js" PATTERN "style.css")
endif()

if(NOT WIN32)
  if(CMDB_BUILD_SERVER)
    add_executable(cmdb-rpc src/ui/rpc_main.c)
    target_compile_options(cmdb-rpc PRIVATE ${CMDB_WARNINGS})
    target_compile_definitions(cmdb-rpc PRIVATE _POSIX_C_SOURCE=200809L)
    target_link_libraries(cmdb-rpc PRIVATE cmdb_core)
    install(TARGETS cmdb-rpc RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES packaging/server/cmdb-server.service
      DESTINATION lib/systemd/system)
    install(FILES packaging/server/server.env.example
      DESTINATION ${CMAKE_INSTALL_DOCDIR}
      RENAME server.env.example)

    find_program(GO_EXECUTABLE go)
    if(GO_EXECUTABLE)
      file(GLOB CMDB_SERVER_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/server/*.go"
        "${CMAKE_CURRENT_SOURCE_DIR}/server/*.html")
      set(CMDB_SERVER_GO_TAGS "")
      if(CMDB_SERVER_DEMO)
        set(CMDB_SERVER_GO_TAGS "-tags=demo")
        message(STATUS "cmdb-server demo mode enabled")
      endif()
      add_custom_command(
        OUTPUT "${CMAKE_BINARY_DIR}/cmdb-server"
        COMMAND "${CMAKE_COMMAND}" -E env CGO_ENABLED=0
          "${GO_EXECUTABLE}" build -trimpath ${CMDB_SERVER_GO_TAGS}
          "-ldflags=${CMDB_SERVER_LDFLAGS}"
          -o "${CMAKE_BINARY_DIR}/cmdb-server" .
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/server"
        DEPENDS ${CMDB_SERVER_SOURCES}
          "${CMAKE_CURRENT_SOURCE_DIR}/server/go.mod"
          "${CMAKE_CURRENT_SOURCE_DIR}/server/go.sum"
        COMMENT "Building cmdb-server")
      add_custom_target(cmdb_server ALL
        DEPENDS "${CMAKE_BINARY_DIR}/cmdb-server")
      install(PROGRAMS "${CMAKE_BINARY_DIR}/cmdb-server"
        DESTINATION ${CMAKE_INSTALL_BINDIR})

      file(GLOB CMDB_AGENT_DOWNLOAD_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/agent/*.go"
        "${CMAKE_CURRENT_SOURCE_DIR}/agent/go.mod"
        "${CMAKE_CURRENT_SOURCE_DIR}/agent/go.sum")
      set(CMDB_AGENT_DOWNLOAD_DIR
        "${CMAKE_BINARY_DIR}/agent-downloads")
      set(CMDB_AGENT_DOWNLOAD_STAGE
        "${CMAKE_BINARY_DIR}/agent-downloads-stage")
      set(CMDB_AGENT_DOWNLOAD_LINUX_DIR
        "${CMDB_AGENT_DOWNLOAD_STAGE}/cmdb-lite-agent-linux-amd64")
      set(CMDB_AGENT_DOWNLOAD_WINDOWS_DIR
        "${CMDB_AGENT_DOWNLOAD_STAGE}/cmdb-lite-agent-windows-amd64")
      set(CMDB_AGENT_DOWNLOAD_LINUX_ARCHIVE
        "${CMDB_AGENT_DOWNLOAD_DIR}/cmdb-lite-agent-linux-amd64.tar.gz")
      set(CMDB_AGENT_DOWNLOAD_WINDOWS_ARCHIVE
        "${CMDB_AGENT_DOWNLOAD_DIR}/cmdb-lite-agent-windows-amd64.zip")
      add_custom_command(
        OUTPUT "${CMDB_AGENT_DOWNLOAD_LINUX_ARCHIVE}"
               "${CMDB_AGENT_DOWNLOAD_WINDOWS_ARCHIVE}"
        COMMAND "${CMAKE_COMMAND}" -E rm -rf
          "${CMDB_AGENT_DOWNLOAD_LINUX_DIR}"
          "${CMDB_AGENT_DOWNLOAD_WINDOWS_DIR}"
          "${CMDB_AGENT_DOWNLOAD_LINUX_ARCHIVE}"
          "${CMDB_AGENT_DOWNLOAD_WINDOWS_ARCHIVE}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory
          "${CMDB_AGENT_DOWNLOAD_DIR}"
          "${CMDB_AGENT_DOWNLOAD_LINUX_DIR}"
          "${CMDB_AGENT_DOWNLOAD_WINDOWS_DIR}"
        COMMAND "${CMAKE_COMMAND}" -E chdir
          "${CMAKE_CURRENT_SOURCE_DIR}/agent"
          "${CMAKE_COMMAND}" -E env CGO_ENABLED=0
          GOOS=linux GOARCH=amd64
          "${GO_EXECUTABLE}" build -trimpath
          "-ldflags=${CMDB_AGENT_LDFLAGS}"
          -o "${CMDB_AGENT_DOWNLOAD_LINUX_DIR}/cmdb-agent" .
        COMMAND "${CMAKE_COMMAND}" -E copy
          "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/cmdb-agent.service"
          "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/agent.json.example"
          "${CMDB_AGENT_DOWNLOAD_LINUX_DIR}"
        COMMAND "${CMAKE_COMMAND}" -E copy
          "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/archive-install.sh"
          "${CMDB_AGENT_DOWNLOAD_LINUX_DIR}/install.sh"
        COMMAND "${CMAKE_COMMAND}" -E chdir
          "${CMDB_AGENT_DOWNLOAD_STAGE}"
          "${CMAKE_COMMAND}" -E tar czf
          "${CMDB_AGENT_DOWNLOAD_LINUX_ARCHIVE}"
          "cmdb-lite-agent-linux-amd64"
        COMMAND "${CMAKE_COMMAND}" -E chdir
          "${CMAKE_CURRENT_SOURCE_DIR}/agent"
          "${CMAKE_COMMAND}" -E env CGO_ENABLED=0
          GOOS=windows GOARCH=amd64
          "${GO_EXECUTABLE}" build -trimpath
          "-ldflags=${CMDB_AGENT_LDFLAGS}"
          -o "${CMDB_AGENT_DOWNLOAD_WINDOWS_DIR}/cmdb-agent.exe" .
        COMMAND "${CMAKE_COMMAND}" -E chdir
          "${CMDB_AGENT_DOWNLOAD_STAGE}"
          "${CMAKE_COMMAND}" -E tar cf
          "${CMDB_AGENT_DOWNLOAD_WINDOWS_ARCHIVE}"
          --format=zip "cmdb-lite-agent-windows-amd64"
        DEPENDS ${CMDB_AGENT_DOWNLOAD_SOURCES}
          "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/cmdb-agent.service"
          "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/agent.json.example"
          "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/archive-install.sh"
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/agent"
        COMMENT "Building downloadable cmdb-agent archives")
      add_custom_target(cmdb_agent_downloads ALL
        DEPENDS "${CMDB_AGENT_DOWNLOAD_LINUX_ARCHIVE}"
                "${CMDB_AGENT_DOWNLOAD_WINDOWS_ARCHIVE}")
      install(FILES
          "${CMDB_AGENT_DOWNLOAD_LINUX_ARCHIVE}"
          "${CMDB_AGENT_DOWNLOAD_WINDOWS_ARCHIVE}"
        DESTINATION ${CMAKE_INSTALL_DATADIR}/cmdb-lite/agent)
      if(CMDB_BUILD_TESTS)
        add_test(NAME cmdb_server_tests
          COMMAND "${GO_EXECUTABLE}" test ./...
          WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/server")
      endif()
    else()
      message(FATAL_ERROR
        "Go was not found; install Go 1.22+ or configure with -DCMDB_BUILD_SERVER=OFF")
    endif()
  endif()
endif()

if(CMDB_BUILD_AGENT AND (CMDB_BUILD_UI OR CMDB_BUILD_SERVER))
  message(FATAL_ERROR
    "CMDB_BUILD_AGENT is a separate package build; configure with "
    "-DCMDB_BUILD_UI=OFF -DCMDB_BUILD_SERVER=OFF")
endif()

if(CMDB_BUILD_AGENT)
  if(WIN32)
    set(CMDB_AGENT_GOOS windows)
  else()
    set(CMDB_AGENT_GOOS linux)
  endif()
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
    set(CMDB_AGENT_GOARCH amd64)
  elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
    set(CMDB_AGENT_GOARCH arm64)
  else()
    message(FATAL_ERROR "Unsupported cmdb-agent architecture: ${CMAKE_SYSTEM_PROCESSOR}")
  endif()
  find_program(GO_EXECUTABLE go)
  if(NOT GO_EXECUTABLE)
    message(FATAL_ERROR
      "Go was not found; install Go 1.22+ or configure with -DCMDB_BUILD_AGENT=OFF")
  endif()
  file(GLOB_RECURSE CMDB_AGENT_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/agent/*.go"
    "${CMAKE_CURRENT_SOURCE_DIR}/agent/go.mod"
    "${CMAKE_CURRENT_SOURCE_DIR}/agent/go.sum")
  set(CMDB_AGENT_OUTPUT
    "${CMAKE_BINARY_DIR}/cmdb-agent${CMAKE_EXECUTABLE_SUFFIX}")
  add_custom_command(
    OUTPUT "${CMDB_AGENT_OUTPUT}"
    COMMAND "${CMAKE_COMMAND}" -E env
      CGO_ENABLED=0
      GOOS=${CMDB_AGENT_GOOS}
      GOARCH=${CMDB_AGENT_GOARCH}
      "${GO_EXECUTABLE}" build -trimpath
      "-ldflags=${CMDB_AGENT_LDFLAGS}"
      -o "${CMDB_AGENT_OUTPUT}" .
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/agent"
    DEPENDS ${CMDB_AGENT_SOURCES}
    COMMENT "Building cmdb-agent")
  add_custom_target(cmdb_agent ALL DEPENDS "${CMDB_AGENT_OUTPUT}")
  install(PROGRAMS "${CMDB_AGENT_OUTPUT}"
    DESTINATION ${CMAKE_INSTALL_BINDIR})
  if(NOT WIN32)
    install(FILES packaging/agent/cmdb-agent.service
      DESTINATION lib/systemd/system)
    install(FILES packaging/agent/agent.json.example
      DESTINATION ${CMAKE_INSTALL_DOCDIR}
      RENAME agent.json.example)
  endif()
  if(CMDB_BUILD_TESTS)
    add_test(NAME cmdb_agent_tests
      COMMAND "${GO_EXECUTABLE}" test ./...
      WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/agent")
  endif()
endif()

if(CMDB_BUILD_TESTS)
  add_executable(cmdb_tests
    tests/test_main.c
    tests/test_agents.c
    tests/test_api.c
    tests/test_ci.c
    tests/test_containers.c
    tests/test_crypto.c
    tests/test_csv.c
    tests/test_cve.c
    tests/test_drawio.c
    tests/test_export.c
    tests/test_graph.c
    tests/test_import.c
    tests/test_ipam.c
    tests/test_relationships.c
    tests/test_scan.c
    tests/test_sbom.c
    tests/test_settings.c
    tests/test_types.c)
  target_compile_options(cmdb_tests PRIVATE ${CMDB_WARNINGS})
  target_link_libraries(cmdb_tests PRIVATE cmdb_core)
  if(NOT WIN32)
    target_compile_definitions(cmdb_tests PRIVATE _POSIX_C_SOURCE=200809L)
  endif()
  add_test(NAME cmdb_tests COMMAND cmdb_tests)
  set_tests_properties(cmdb_tests PROPERTIES
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
endif()

if(CMDB_BUILD_FUZZERS)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "CMDB_BUILD_FUZZERS requires Clang")
  endif()
  add_executable(fuzz_csv fuzz/fuzz_csv.c)
  target_compile_options(fuzz_csv PRIVATE
    -fsanitize=fuzzer,address,undefined
    -fno-omit-frame-pointer)
  target_link_options(fuzz_csv PRIVATE
    -fsanitize=fuzzer,address,undefined)
  target_link_libraries(fuzz_csv PRIVATE cmdb_core)
endif()

if(CMDB_BUILD_UI)
  find_package(Python3 COMPONENTS Interpreter QUIET)
  if(Python3_Interpreter_FOUND)
    add_custom_target(web-bundle
      COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/packaging/embed_web.py
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
      COMMENT "Regenerating embedded web UI")
  endif()
endif()

if(CMDB_BUILD_UI OR CMDB_BUILD_AGENT OR (NOT WIN32 AND CMDB_BUILD_SERVER))
  set(CPACK_PACKAGE_VENDOR "Roger Bergling")
  set(CPACK_PACKAGE_CONTACT "github@bergling.net")
  set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
  set(CPACK_PACKAGE_INSTALL_DIRECTORY "cmdb-lite")

  if(CMDB_BUILD_AGENT)
    set(CPACK_PACKAGE_NAME "cmdb-lite-agent")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
      "Application inventory agent for cmdb-lite")
    set(CPACK_PACKAGE_INSTALL_DIRECTORY "cmdb-lite-agent")
  elseif(CMDB_BUILD_UI)
    set(CPACK_PACKAGE_NAME "cmdb-lite")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
      "Local-first encrypted Configuration Management Database")
    set(CPACK_PACKAGE_EXECUTABLES "cmdb" "cmdb-lite")
  else()
    set(CPACK_PACKAGE_NAME "cmdb-lite-server")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
      "Authenticated cmdb-lite CMDB server")
  endif()

  if(WIN32)
    if(CMDB_BUILD_AGENT)
      set(CPACK_PACKAGE_FILE_NAME
        "cmdb-lite-agent-${PROJECT_VERSION}-windows-x64")
      set(CPACK_GENERATOR "ZIP")
    else()
      set(CPACK_PACKAGE_FILE_NAME
        "cmdb-lite-${PROJECT_VERSION}-windows-x64")
      set(CPACK_GENERATOR "WIX;ZIP")
      set(CPACK_WIX_UPGRADE_GUID
        "{B82FCBFC-5F09-4813-9140-371DE9B6B3AF}")
      set(CPACK_WIX_PRODUCT_ICON
        "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/cmdb-lite.ico")
      set(CPACK_WIX_PROGRAM_MENU_FOLDER "cmdb-lite")
      set(CPACK_WIX_INSTALL_SCOPE "perMachine")
    endif()
  elseif(CMDB_BUILD_AGENT)
    set(CPACK_PACKAGE_FILE_NAME
      "cmdb-lite-agent-${PROJECT_VERSION}-linux-${CMAKE_SYSTEM_PROCESSOR}")
    set(CPACK_GENERATOR "TGZ;DEB;RPM")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER
      "Roger Bergling <github@bergling.net>")
    set(CPACK_DEBIAN_PACKAGE_SECTION "admin")
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS OFF)
    set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
    set(CPACK_RPM_PACKAGE_LICENSE "MIT")
    set(CPACK_RPM_PACKAGE_GROUP "Applications/System")
    set(CPACK_RPM_PACKAGE_DESCRIPTION
      "${CPACK_PACKAGE_DESCRIPTION_SUMMARY}")
    set(CMDB_RPM_REQUIRES "shadow-utils")
  elseif(CMDB_BUILD_UI)
    set(CPACK_PACKAGE_FILE_NAME
      "cmdb-lite-${PROJECT_VERSION}-linux-${CMAKE_SYSTEM_PROCESSOR}")
    set(CPACK_GENERATOR "TGZ;DEB;RPM")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER
      "Roger Bergling <github@bergling.net>")
    set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
    set(CPACK_RPM_PACKAGE_LICENSE "MIT")
    set(CPACK_RPM_PACKAGE_GROUP "Applications/System")
    set(CPACK_RPM_PACKAGE_DESCRIPTION
      "${CPACK_PACKAGE_DESCRIPTION_SUMMARY}")
    set(CMDB_RPM_REQUIRES
      "gtk3, webkit2gtk4.1, expat, openssl-libs, glib2")
  else()
    set(CPACK_PACKAGE_FILE_NAME
      "cmdb-lite-server-${PROJECT_VERSION}-linux-${CMAKE_SYSTEM_PROCESSOR}")
    set(CPACK_GENERATOR "TGZ;DEB;RPM")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER
      "Roger Bergling <github@bergling.net>")
    set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
    set(CPACK_RPM_PACKAGE_LICENSE "MIT")
    set(CPACK_RPM_PACKAGE_GROUP "Applications/System")
    set(CPACK_RPM_PACKAGE_DESCRIPTION
      "${CPACK_PACKAGE_DESCRIPTION_SUMMARY}")
    set(CMDB_RPM_REQUIRES "expat, openssl-libs, zlib")
  endif()

  if(NOT WIN32)
    if(CMDB_PACKAGE_VARIANT)
      string(APPEND CPACK_PACKAGE_FILE_NAME "-${CMDB_PACKAGE_VARIANT}")
    endif()
    if((CMDB_BUILD_UI OR CMDB_BUILD_SERVER) AND NOT CMDB_STATIC_CRYPTO_LINKED)
      string(APPEND CMDB_RPM_REQUIRES ", sqlcipher, libsodium")
    endif()
    set(CPACK_RPM_PACKAGE_REQUIRES "${CMDB_RPM_REQUIRES}")
    set(CPACK_RPM_PACKAGE_AUTOREQ ON)
    set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
  endif()

  if(NOT WIN32 AND CMDB_BUILD_AGENT)
    set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/debian/postinst"
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/debian/prerm"
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/debian/postrm")
    set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/rpm/post.sh")
    set(CPACK_RPM_PRE_UNINSTALL_SCRIPT_FILE
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/rpm/preun.sh")
    set(CPACK_RPM_POST_UNINSTALL_SCRIPT_FILE
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/agent/rpm/postun.sh")
  elseif(NOT WIN32 AND CMDB_BUILD_SERVER)
    set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/server/debian/postinst"
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/server/debian/prerm")
    set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/server/rpm/post.sh")
    set(CPACK_RPM_PRE_UNINSTALL_SCRIPT_FILE
      "${CMAKE_CURRENT_SOURCE_DIR}/packaging/server/rpm/preun.sh")
  endif()

  include(CPack)
endif()
