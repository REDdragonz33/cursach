cmake_minimum_required(VERSION 3.16)
project(PassAnalyzer VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets)
find_package(OpenSSL REQUIRED)

add_executable(PassAnalyzer
    src/main.cpp
    src/mainwindow.h
    src/mainwindow.cpp
    src/passwordanalyzer.h
    src/passwordanalyzer.cpp
    src/dictionarymanager.h
    src/dictionarymanager.cpp
    src/recordmanager.h
    src/recordmanager.cpp
    src/authmanager.h
    src/authmanager.cpp
)

target_link_libraries(PassAnalyzer PRIVATE Qt6::Widgets OpenSSL::Crypto)
target_include_directories(PassAnalyzer PRIVATE src)
