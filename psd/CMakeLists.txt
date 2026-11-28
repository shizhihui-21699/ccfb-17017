add_library(psd_auth
  src/types.cpp
  src/permission_store.cpp
  src/door_control_service.cpp
)
target_include_directories(psd_auth PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

add_executable(psd_demo src/demo.cpp)
target_link_libraries(psd_demo PRIVATE psd_auth)

add_executable(test_permission tests/test_permission.cpp)
target_link_libraries(test_permission PRIVATE psd_auth)
add_test(NAME permission_layer COMMAND test_permission)
