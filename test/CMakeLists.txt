
list(APPEND srcs PwDialogMock.h importPEM.cpp main.cpp main.h
	newKey.cpp pem.cpp export.cpp renewal.cpp validity.cpp mlkem.cpp
	compare.cpp)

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
  foreach(target IN ITEMS test_token test_cli_token test_password test_context_auth
      test_generation_policy)
    add_executable(${target} EXCLUDE_FROM_ALL test/${target}.cpp)
    set_target_properties(${target} PROPERTIES MACOSX_BUNDLE FALSE)
    target_link_libraries(${target} PRIVATE ${QT}::Test xcalib)
    target_link_options(${target} PRIVATE -pthread)
    if(APPLE)
      target_link_libraries(${target} PRIVATE ${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY})
    endif()
    target_compile_definitions(${target} PRIVATE MOCK_PKCS11="$<TARGET_FILE:mock_pkcs11>")
    add_dependencies(${target} mock_pkcs11)
    add_dependencies(tests ${target})
    add_test(NAME ${target} COMMAND ${target})
    set_tests_properties(${target} PROPERTIES LABELS console TIMEOUT 60)
  endforeach()
  set_tests_properties(test_token test_context_auth test_generation_policy PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
  # windeployqt only deploys the Windows platform plugin next to xca.
  if(WIN32 AND TARGET ${QT}::QOffscreenIntegrationPlugin)
    foreach(target IN ITEMS test_token test_context_auth test_generation_policy)
      set_property(TEST ${target} APPEND PROPERTY ENVIRONMENT
        "QT_QPA_PLATFORM_PLUGIN_PATH=$<TARGET_FILE_DIR:${QT}::QOffscreenIntegrationPlugin>")
    endforeach()
  endif()
endif()

if (APPLE)
  target_link_libraries(testxca
	${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY}
  )
endif()
