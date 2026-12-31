
list(APPEND srcs crlSigning.cpp)
list(APPEND srcs PwDialogMock.h importPEM.cpp main.cpp main.h
	newKey.cpp pem.cpp export.cpp renewal.cpp validity.cpp mlkem.cpp
	compare.cpp)
list(APPEND srcs certificateSigning.cpp)

list(APPEND srcs csrSigning.cpp)
list(TRANSFORM srcs PREPEND ${PROJECT_SOURCE_DIR}/test/)

add_executable(testxca img/imgres.qrc ${srcs}
		${UI_FILES} ${PROJECT_BINARY_DIR}/local.h)

add_test(NAME testxca COMMAND testxca)
set_tests_properties(testxca PROPERTIES LABELS gui)
add_dependencies(tests testxca)
target_link_libraries(testxca ${ASAN_LIB} ${QT}::Test xcalib)
target_link_options(testxca PRIVATE -pthread)

if(BUILD_TESTING)
  add_library(mock_pkcs11 MODULE EXCLUDE_FROM_ALL test/mock_pkcs11.cpp)
  set_target_properties(mock_pkcs11 PROPERTIES CXX_VISIBILITY_PRESET default
    AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
  target_compile_definitions(testxca PRIVATE MOCK_PKCS11="$<TARGET_FILE:mock_pkcs11>")
  add_dependencies(testxca mock_pkcs11)
  if(ADDRESS_SANITIZER)
    target_link_options(mock_pkcs11 PRIVATE ${ASAN_LIB})
  endif()
  # A separate copy of the mock can be loaded by the real CLI child process.
  add_library(mock_cli_status MODULE EXCLUDE_FROM_ALL test/mock_pkcs11.cpp)
  set_target_properties(mock_cli_status PROPERTIES CXX_VISIBILITY_PRESET default
    AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
  target_compile_definitions(mock_cli_status PRIVATE XCA_CLI_STATUS_MOCK)
  target_link_libraries(mock_cli_status PRIVATE ${QT}::Core OpenSSL::Crypto ${ASAN_LIB})
  set(mock_tests test_token test_cli_token test_password test_token_retry
    test_cli_status test_management_prompt test_context_auth test_generation_policy)
  foreach(target IN ITEMS ${mock_tests} test_issuance)
    add_executable(${target} EXCLUDE_FROM_ALL test/${target}.cpp)
    set_target_properties(${target} PROPERTIES MACOSX_BUNDLE FALSE)
    target_link_libraries(${target} PRIVATE ${QT}::Test xcalib)
    target_link_options(${target} PRIVATE -pthread)
    if(APPLE)
      target_link_libraries(${target} PRIVATE ${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY})
    endif()
    if(target IN_LIST mock_tests)
      target_compile_definitions(${target} PRIVATE MOCK_PKCS11="$<TARGET_FILE:mock_pkcs11>")
      add_dependencies(${target} mock_pkcs11)
    endif()
    add_dependencies(tests ${target})
    add_test(NAME ${target} COMMAND ${target})
    set_tests_properties(${target} PROPERTIES LABELS console TIMEOUT 60)
  endforeach()
  add_dependencies(test_cli_status ${CMAKE_PROJECT_NAME} mock_cli_status)
  target_compile_definitions(test_cli_status PRIVATE
    XCA_PROGRAM="$<TARGET_FILE:${CMAKE_PROJECT_NAME}>"
    CLI_MODULE="$<TARGET_FILE:mock_cli_status>")
  set_tests_properties(test_management_prompt test_context_auth
    test_generation_policy PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
  set_tests_properties(test_cli_status test_issuance PROPERTIES TIMEOUT 150)
  target_sources(test_issuance PRIVATE img/imgres.qrc ${UI_FILES})
  add_dependencies(test_issuance ${CMAKE_PROJECT_NAME})
  target_compile_definitions(test_issuance PRIVATE XCA_PROGRAM="$<TARGET_FILE:${CMAKE_PROJECT_NAME}>")
  set_tests_properties(test_issuance PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
  if(WIN32 AND TARGET ${QT}::QOffscreenIntegrationPlugin)
    # windeployqt only deploys the Windows platform plugin next to xca.
    set_property(TEST test_issuance APPEND PROPERTY ENVIRONMENT
      "QT_QPA_PLATFORM_PLUGIN_PATH=$<TARGET_FILE_DIR:${QT}::QOffscreenIntegrationPlugin>")
    set_property(TEST test_management_prompt APPEND PROPERTY ENVIRONMENT
      "QT_QPA_PLATFORM_PLUGIN_PATH=$<TARGET_FILE_DIR:${QT}::QOffscreenIntegrationPlugin>")
    set_property(TEST test_context_auth APPEND PROPERTY ENVIRONMENT
      "QT_QPA_PLATFORM_PLUGIN_PATH=$<TARGET_FILE_DIR:${QT}::QOffscreenIntegrationPlugin>")
    set_property(TEST test_generation_policy APPEND PROPERTY ENVIRONMENT
      "QT_QPA_PLATFORM_PLUGIN_PATH=$<TARGET_FILE_DIR:${QT}::QOffscreenIntegrationPlugin>")
  endif()
  if(WIN32)
    # Qt 5.15.2 crashes when showing QMessageBox with the offscreen plugin on Windows.
    set_property(TEST test_token PROPERTY ENVIRONMENT "QT_QPA_PLATFORM=windows")
  else()
    set_property(TEST test_token PROPERTY ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
  endif()
endif()

if (APPLE)
  target_link_libraries(testxca
	${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY}
  )
endif()

if(BUILD_TESTING)
  if(NOT TARGET mock_pkcs11)
    add_library(mock_pkcs11 MODULE EXCLUDE_FROM_ALL test/mock_pkcs11.cpp)
    set_target_properties(mock_pkcs11 PROPERTIES CXX_VISIBILITY_PRESET default
      AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
    if(ADDRESS_SANITIZER)
      target_link_options(mock_pkcs11 PRIVATE ${ASAN_LIB})
    endif()
  endif()
  add_executable(test_hsm_signing EXCLUDE_FROM_ALL test/test_hsm_signing.cpp)
  set_target_properties(test_hsm_signing PROPERTIES MACOSX_BUNDLE FALSE)
  target_link_libraries(test_hsm_signing PRIVATE ${QT}::Test xcalib)
  target_link_options(test_hsm_signing PRIVATE -pthread)
  if(APPLE)
    target_link_libraries(test_hsm_signing PRIVATE ${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY})
  endif()
  target_compile_definitions(test_hsm_signing PRIVATE MOCK_PKCS11="$<TARGET_FILE:mock_pkcs11>")
  add_dependencies(test_hsm_signing mock_pkcs11)
  add_dependencies(tests test_hsm_signing)
  add_test(NAME test_hsm_signing COMMAND test_hsm_signing)
  set_tests_properties(test_hsm_signing PROPERTIES LABELS console TIMEOUT 90)

  add_executable(test_hsm_generation EXCLUDE_FROM_ALL test/test_hsm_generation.cpp)
  set_target_properties(test_hsm_generation PROPERTIES MACOSX_BUNDLE FALSE)
  target_link_libraries(test_hsm_generation PRIVATE ${QT}::Test xcalib)
  target_link_options(test_hsm_generation PRIVATE -pthread)
  if(APPLE)
    target_link_libraries(test_hsm_generation PRIVATE ${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY})
  endif()
  target_compile_definitions(test_hsm_generation PRIVATE MOCK_PKCS11="$<TARGET_FILE:mock_pkcs11>")
  add_dependencies(test_hsm_generation mock_pkcs11)
  add_dependencies(tests test_hsm_generation)
  add_test(NAME test_hsm_generation COMMAND test_hsm_generation)
  set_tests_properties(test_hsm_generation PROPERTIES LABELS console TIMEOUT 90)
endif()
