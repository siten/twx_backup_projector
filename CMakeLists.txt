cmake_minimum_required(VERSION 3.21)
cmake_policy(SET CMP0091 NEW)

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

project(twx_backup_projector LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(DEFINED VCPKG_TARGET_TRIPLET AND NOT VCPKG_TARGET_TRIPLET MATCHES "static")
  message(FATAL_ERROR "twx_backup_projector requires a static triplet such as x64-windows-static; got ${VCPKG_TARGET_TRIPLET}")
endif()

find_package(OpenSSL REQUIRED)
find_package(Boost CONFIG REQUIRED COMPONENTS algorithm filesystem nowide)
find_package(pugixml CONFIG REQUIRED)
find_package(fmt CONFIG REQUIRED)
find_package(spdlog CONFIG REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(SQLiteCpp CONFIG REQUIRED)
find_package(libjpeg-turbo CONFIG REQUIRED)

add_executable(twx_backup_projector
  src/main.cpp
  src/common.cpp
  src/proto_reader.cpp
  src/crypto.cpp
  src/twx_xml.cpp
  src/legacy_backup.cpp
  src/roam_backup.cpp
  src/jpeg_thumb.cpp
  src/phone_row.cpp
  src/phone_store.cpp
  src/catalog_store.cpp
  src/common.hpp
  src/proto_reader.hpp
  src/crypto.hpp
  src/twx_xml.hpp
  src/legacy_backup.hpp
  src/roam_backup.hpp
  src/jpeg_thumb.hpp
  src/phone_row.hpp
  src/backup_message.hpp
  src/phone_store.hpp
  src/catalog_store.hpp
)

target_include_directories(twx_backup_projector PRIVATE src)
target_compile_definitions(twx_backup_projector PRIVATE
  SPDLOG_WCHAR_TO_UTF8_SUPPORT
  SPDLOG_UTF8_TO_WCHAR_CONSOLE
)
target_link_libraries(twx_backup_projector PRIVATE
  OpenSSL::Crypto
  Boost::algorithm
  Boost::filesystem
  Boost::nowide
  fmt::fmt
  spdlog::spdlog_header_only
  unofficial::sqlite3::sqlite3
  SQLiteCpp
  pugixml::pugixml
  $<IF:$<TARGET_EXISTS:libjpeg-turbo::turbojpeg-static>,libjpeg-turbo::turbojpeg-static,libjpeg-turbo::turbojpeg>
)

if(MSVC)
  target_compile_options(twx_backup_projector PRIVATE /W4 /utf-8)
  set_property(TARGET twx_backup_projector PROPERTY
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
else()
  target_compile_options(twx_backup_projector PRIVATE -Wall -Wextra -Wpedantic)
endif()
