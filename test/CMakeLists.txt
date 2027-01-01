
list(APPEND srcs
	PwDialogMock.h importPEM.cpp main.cpp main.h
	newKey.cpp pem.cpp export.cpp renewal.cpp validity.cpp mlkem.cpp
	compare.cpp test_token.cpp
)

list(TRANSFORM srcs PREPEND ${PROJECT_SOURCE_DIR}/test/)

add_executable(testxca img/imgres.qrc ${srcs}
		${UI_FILES} ${PROJECT_BINARY_DIR}/local.h)

add_test(NAME testxca COMMAND testxca)
set_tests_properties(testxca PROPERTIES LABELS gui)
# The console CI job can exercise the token rows without a display or a card.
add_test(NAME test_token_operation COMMAND testxca tokenOperation)
set_tests_properties(test_token_operation PROPERTIES LABELS console
  ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 60)
if(WIN32 AND TARGET ${QT}::QOffscreenIntegrationPlugin)
  set_property(TEST test_token_operation APPEND PROPERTY ENVIRONMENT
    "QT_QPA_PLATFORM_PLUGIN_PATH=$<TARGET_FILE_DIR:${QT}::QOffscreenIntegrationPlugin>")
endif()
# Both invocations of testxca use testdb.xdb in the same working directory.
set_tests_properties(testxca test_token_operation PROPERTIES RESOURCE_LOCK testxca_db)
add_dependencies(tests testxca)
target_link_libraries(testxca ${ASAN_LIB} ${QT}::Test xcalib)
target_link_options(testxca PRIVATE -pthread)

if (APPLE)
  target_link_libraries(testxca
	${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY}
  )
endif()
