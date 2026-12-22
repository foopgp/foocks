# foocks - certificate and key server
#
# SPDX-License-Identifier: GPL-2.0-only
cmake_minimum_required(VERSION 3.25)
project(foocks LANGUAGES C)

# The version shown by --version, the HTML footer and the User-Agent, read
# where it cannot go stale: the head of debian/changelog when a package is
# built (the exact version shipped, as onak-foopgp does), else git describe
# on upstream tags only (as pgpid does: --match keeps debian/0.0.8-1 out).
# A packager or a tarball may pass -DFOOCKS_VERSION=... and none of this runs.
# git describe is read at configure time: reconfigure after a new tag.
if(NOT FOOCKS_VERSION AND EXISTS "${CMAKE_SOURCE_DIR}/debian/changelog")
  find_program(DPKG_PARSECHANGELOG dpkg-parsechangelog)
  if(DPKG_PARSECHANGELOG)
    execute_process(
      COMMAND ${DPKG_PARSECHANGELOG} -l${CMAKE_SOURCE_DIR}/debian/changelog
              --show-field Version
      OUTPUT_VARIABLE FOOCKS_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET)
  endif()
endif()
if(NOT FOOCKS_VERSION)
  find_package(Git QUIET)
  if(GIT_FOUND)
    execute_process(
      COMMAND ${GIT_EXECUTABLE} describe --match=[0-9]* --dirty --broken --always
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
      OUTPUT_VARIABLE FOOCKS_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET)
  endif()
endif()
if(NOT FOOCKS_VERSION)
  set(FOOCKS_VERSION unknown)
endif()
message(STATUS "foocks version: ${FOOCKS_VERSION}")
include(GNUInstallDirs)
# Where the HTML template is read from by default (directive templates).
add_compile_definitions(FOOCKS_TEMPLATES="${CMAKE_INSTALL_FULL_DATADIR}/foocks/templates")
# Where the static pages are served from by default (directive html).
add_compile_definitions(FOOCKS_HTML="${CMAKE_INSTALL_FULL_DATADIR}/foocks/html")
# Where the reverse proxy examples go, named by foocksd --help (the man page).
add_compile_definitions(FOOCKS_EXAMPLES="${CMAKE_INSTALL_FULL_DOCDIR}/examples")

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
add_compile_options(-Wall -Wextra)
# POSIX.1-2008 on top of plain C17: clocks, sockets, files.
add_compile_definitions(_POSIX_C_SOURCE=200809L FOOCKS_VERSION="${FOOCKS_VERSION}")

option(FOOCKS_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(FOOCKS_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)
find_package(SQLite3 REQUIRED)

# sq/: the Rust layer over Sequoia (docs/IMPLEMENTATION.md), built by cargo
# offline. CARGO_HOME, if set, points cargo at the crate sources (Debian:
# /usr/share/cargo/registry).
find_program(CARGO cargo REQUIRED)
set(SQ_DIR ${CMAKE_CURRENT_SOURCE_DIR}/sq)
set(SQ_LIB ${CMAKE_CURRENT_BINARY_DIR}/sq/release/libfoocks_sq.a)
file(GLOB SQ_SOURCES CONFIGURE_DEPENDS ${SQ_DIR}/src/*.rs)
add_custom_command(
  OUTPUT ${SQ_LIB}
  COMMAND ${CMAKE_COMMAND} -E env CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR}/sq
          ${CARGO} build --release --offline --manifest-path ${SQ_DIR}/Cargo.toml
  DEPENDS ${SQ_DIR}/Cargo.toml ${SQ_SOURCES}
  COMMENT "Building sq/ (Rust) with cargo"
  VERBATIM)
add_custom_target(sq_build DEPENDS ${SQ_LIB})
add_library(foocks_sq STATIC IMPORTED)
set_target_properties(foocks_sq PROPERTIES
  IMPORTED_LOCATION ${SQ_LIB}
  INTERFACE_INCLUDE_DIRECTORIES ${SQ_DIR}
  INTERFACE_LINK_LIBRARIES "OpenSSL::SSL;OpenSSL::Crypto;ZLIB::ZLIB;Threads::Threads;${CMAKE_DL_LIBS};m")
add_dependencies(foocks_sq sq_build)

# The rules of SPEC.md, in C.
add_library(foocks_core STATIC src/rules.c src/reach.c src/conf.c src/store.c src/backend.c src/util.c src/hkp.c
                        src/json.c src/template.c)
target_include_directories(foocks_core PUBLIC src)
target_link_libraries(foocks_core PUBLIC foocks_sq SQLite::SQLite3 OpenSSL::Crypto)

enable_testing()
add_library(testlib STATIC tests/testlib.c)
target_include_directories(testlib PUBLIC tests)
target_link_libraries(testlib PUBLIC foocks_core)

add_executable(rules_test tests/rules_test.c)
target_link_libraries(rules_test testlib)

add_executable(store_test tests/store_test.c)
target_link_libraries(store_test testlib)
add_test(NAME store COMMAND store_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring)

add_executable(reach_test tests/reach_test.c)
target_link_libraries(reach_test testlib)
add_test(NAME reach COMMAND reach_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring)

add_executable(hkp_test tests/hkp_test.c)
target_link_libraries(hkp_test testlib)
add_test(NAME hkp COMMAND hkp_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring
         ${CMAKE_CURRENT_SOURCE_DIR}/templates/key_index.html)

add_executable(clean_test tests/clean_test.c)
target_link_libraries(clean_test testlib)
add_test(NAME clean COMMAND clean_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring)
add_test(NAME propagation
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/propagation_test.sh $<TARGET_FILE:foocksd>
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring)
set_tests_properties(propagation PROPERTIES SKIP_RETURN_CODE 77)

add_test(NAME foocksd
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/foocksd_test.sh $<TARGET_FILE:foocksd>
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring)
set_tests_properties(foocksd PROPERTIES SKIP_RETURN_CODE 77)

add_test(NAME forms
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/forms_test.sh $<TARGET_FILE:foocks>
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring)

foreach(kind keybox certd)
  add_test(NAME backend_${kind}
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/backend_test.sh $<TARGET_FILE:foocks>
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring ${kind})
  set_tests_properties(backend_${kind} PROPERTIES SKIP_RETURN_CODE 77)
endforeach()
add_test(NAME rules COMMAND rules_test ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring)

# foocksd: libmicrohttpd (libmicrohttpd-dev).
find_path(MHD_INCLUDE_DIR microhttpd.h REQUIRED)
find_library(MHD_LIBRARY NAMES microhttpd REQUIRED PATH_SUFFIXES lib/x86_64-linux-gnu)
find_package(CURL REQUIRED)
# Following another server (foocksd's peers, foocks-sync): libcurl.
add_library(foocks_follow STATIC src/follow.c)
target_link_libraries(foocks_follow PUBLIC foocks_core CURL::libcurl Threads::Threads)
# foocks-sync: a store kept as a key server serves it (its own package).
add_executable(foocks-sync src/foocks-sync.c)
target_link_libraries(foocks-sync foocks_follow)
install(TARGETS foocks-sync DESTINATION ${CMAKE_INSTALL_BINDIR})
add_test(NAME sync
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/sync_test.sh $<TARGET_FILE:foocksd> $<TARGET_FILE:foocks>
          $<TARGET_FILE:foocks-sync> ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring)
set_tests_properties(sync PROPERTIES SKIP_RETURN_CODE 77)
add_test(NAME pages
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/pages_test.sh $<TARGET_FILE:foocksd> ${CMAKE_CURRENT_SOURCE_DIR}/html)
set_tests_properties(pages PROPERTIES SKIP_RETURN_CODE 77)
add_custom_command(
  OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/sync-000-default.conf
  COMMAND foocks-sync --reference > ${CMAKE_CURRENT_BINARY_DIR}/sync-000-default.conf
  DEPENDS foocks-sync
  VERBATIM)
add_custom_target(sync_default_conf ALL DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/sync-000-default.conf)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/sync-000-default.conf
        DESTINATION ${CMAKE_INSTALL_FULL_SYSCONFDIR}/foocks-sync/conf.d RENAME 000-default.conf)

add_executable(foocksd src/foocksd.c src/peers.c)
target_include_directories(foocksd PRIVATE ${MHD_INCLUDE_DIR})
target_link_libraries(foocksd foocks_follow ${MHD_LIBRARY})
install(TARGETS foocksd DESTINATION ${CMAKE_INSTALL_SBINDIR})

add_executable(foocks src/foocks.c)
target_link_libraries(foocks foocks_core)

# 000-default.conf: every directive, commented, from the table of conf.c.
add_custom_command(
  OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/000-default.conf
  COMMAND foocks conf --reference > ${CMAKE_CURRENT_BINARY_DIR}/000-default.conf
  DEPENDS foocks
  VERBATIM)
add_custom_target(default_conf ALL DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/000-default.conf)
install(TARGETS foocks DESTINATION ${CMAKE_INSTALL_BINDIR})
# The file bash-completion loads only asks foocks for its own completion.
install(FILES bash-completion/foocks DESTINATION ${CMAKE_INSTALL_DATADIR}/bash-completion/completions)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/000-default.conf DESTINATION ${CMAKE_INSTALL_FULL_SYSCONFDIR}/foocks/conf.d)
# A TLS reverse proxy in front of foocksd: Apache and nginx sites, to adapt.
install(DIRECTORY examples/ DESTINATION ${CMAKE_INSTALL_DOCDIR}/examples PATTERN cron EXCLUDE)
# foocks-sync from cron.
install(FILES examples/cron/foocks-sync DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/foocks-sync/examples
        RENAME cron)
# The HTML of op=index without options=mr, and the static pages foocksd
# serves (directive html).
install(DIRECTORY templates/ DESTINATION ${CMAKE_INSTALL_DATADIR}/foocks/templates)
install(DIRECTORY html/ DESTINATION ${CMAKE_INSTALL_DATADIR}/foocks/html)
# The specification among them, as pages: the SPEC and the multi-search
# (docs/MULTI-SEARCH.md), with cmark-gfm, or pandoc.
find_program(CMARK_GFM cmark-gfm)
find_program(PANDOC pandoc)
if(CMARK_GFM OR PANDOC)
  add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/spec.html
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tools/spec2html.sh ${CMAKE_CURRENT_SOURCE_DIR}/SPEC.md
            ${CMAKE_CURRENT_BINARY_DIR}/spec.html
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/SPEC.md ${CMAKE_CURRENT_SOURCE_DIR}/tools/spec2html.sh)
  add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/multi-search.html
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tools/spec2html.sh ${CMAKE_CURRENT_SOURCE_DIR}/docs/MULTI-SEARCH.md
            ${CMAKE_CURRENT_BINARY_DIR}/multi-search.html multi-search
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/docs/MULTI-SEARCH.md ${CMAKE_CURRENT_SOURCE_DIR}/tools/spec2html.sh)
  add_custom_target(spec_html ALL DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/spec.html
                                          ${CMAKE_CURRENT_BINARY_DIR}/multi-search.html)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/spec.html ${CMAKE_CURRENT_BINARY_DIR}/multi-search.html
          DESTINATION ${CMAKE_INSTALL_DATADIR}/foocks/html)
else()
  message(WARNING "neither cmark-gfm nor pandoc: no spec.html nor multi-search.html")
endif()

add_executable(conf_test tests/conf_test.c)
target_link_libraries(conf_test foocks_core)
add_test(NAME conf COMMAND conf_test)

add_executable(rules_bench tests/rules_bench.c)
target_link_libraries(rules_bench foocks_core)

add_executable(sq_report tests/sq_report.c)
target_link_libraries(sq_report foocks_sq)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
  add_test(NAME keyring
    COMMAND ${CMAKE_COMMAND} -DREPORT=$<TARGET_FILE:sq_report> -DPYTHON=${Python3_EXECUTABLE}
            -DKEYRING=${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/keyring.cmake)
endif()

# Under the sanitizers, the first error fails the test instead of a
# message lost in its output.
if(FOOCKS_SANITIZE)
  get_property(all_tests DIRECTORY PROPERTY TESTS)
  set_tests_properties(${all_tests} PROPERTIES
    ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1;ASAN_OPTIONS=detect_leaks=1")
endif()
