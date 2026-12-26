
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
endif()
