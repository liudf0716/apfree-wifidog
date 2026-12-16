# Define source file groups
set(src_apfreewifidog
	main.c gateway.c commandline.c conf.c debug.c
	firewall.c centralserver.c http.c auth.c client_list.c
	util.c wdctlx_thread.c safe.c
	tls_thread.c wd_client.c wd_util.c mqtt_thread.c
	api_handlers_auth.c
	api_handlers_wifi.c
	api_handlers_sys.c
	hotplug_listener.c
	ws_thread.c api_handlers.c api_routes.c api_handlers_bpf.c api_handlers_vpn.c
	long_conn.c
	uci_helper.c
	client_snapshot.c dns_snoop.c
	portal_cache.c
	portal_ticket.c
	roam_sync.c
	bpf_qos.c
)

if(USE_UCI_COMPAT)
	list(APPEND src_apfreewifidog uci_compat.c)
endif()

set(src_fw3
	fw_iptables.c fw3_iptc.c ipset.c
)

set(src_fw4
	fw_nft.c
)

set(src_vpp
	fw_vpp.c
)



set(src_wdctlx 
	wdctlx.c util.c debug.c
)

# Define common libraries
set(common_libs
	pthread m z json-c ssl crypto
	event event_pthreads event_openssl netfilter_queue
	resolv mosquitto ${UCI_LIBRARIES}
)

if(HAVE_LIBBPF)
	list(APPEND common_libs bpf)
endif()

# Set compiler flags
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} --std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wmissing-declarations -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -Werror=int-conversion -Werror=return-type -Werror=format-security")
if(AW_SANITIZE)
	set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address,undefined -fno-omit-frame-pointer -g")
	set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined")
	message(STATUS "Building with ASan and UBSan enabled")
endif()
if(AW_DEBUG)
	set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -ggdb")
	message(STATUS "Building in DEBUG mode")
else()
	set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -O2")
	message(STATUS "Building in RELEASE mode")
endif()

if(ENABLE_REMOTE_SHELL)
	list(APPEND src_apfreewifidog client_library/shell_executor.c)
	add_definitions(-DENABLE_REMOTE_SHELL)
	message(STATUS "Building with remote shell API enabled (still requires EnableRemoteShell yes)")
else()
	message(STATUS "Remote shell API disabled at compile time")
endif()

# If libbpf was detected at configure time, expose a define so source
# can enable runtime features (bpf_qos, nft helpers, portal DNS ringbuf).
if(HAVE_LIBBPF)
	message(STATUS "Configuring build with libbpf support")
	add_definitions(-DHAVE_LIBBPF)
else()
	message(STATUS "libbpf not found at configure time")
endif()

# Handle firewall version
if(AW_FW3)
	set(fw_source ${src_fw3})
	set(fw_libs dl ip4tc iptext iptext4 xtables)
	add_definitions(-DAW_FW3)
	message(STATUS "Building with fw3")
	set(src_fw3
		fw_iptables.c fw3_iptc.c ipset.c
	)
elseif(AW_VPP)
	set(fw_source ${src_vpp})
	add_definitions(-DAW_VPP)
	message(STATUS "Building with VPP")
	set(src_vpp
		fw_vpp.c
	)
else()
	set(fw_source ${src_fw4})
	set(fw_libs nftnl mnl)
	if(HAVE_LIBBPF)
		list(APPEND fw_libs bpf)
	endif()
	add_definitions(-DAW_FW4)
	message(STATUS "Building with fw4")
	set(src_fw4
		fw_nft.c
	)
endif()

# Build targets
add_executable(wdctlx ${src_wdctlx})

add_executable(wifidogx 
	${src_apfreewifidog}
	${fw_source}
)

target_link_libraries(wifidogx
	${common_libs}
	${fw_libs}
	${CURL_LIBRARIES}
)

target_link_libraries(wdctlx
	event
)

# Installation
install(TARGETS wifidogx wdctlx
	RUNTIME DESTINATION bin
)

if(BUILD_TESTING)
add_executable(test_bpf_abi ${CMAKE_SOURCE_DIR}/test/test_bpf_abi.c)
add_test(NAME bpf_abi COMMAND test_bpf_abi)

add_executable(test_review_fixes
	${CMAKE_SOURCE_DIR}/test/test_review_fixes.c
	util.c
	debug.c
	safe.c
	client_list.c
)
target_include_directories(test_review_fixes PRIVATE
	${CMAKE_CURRENT_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/include
	${JSONC_INCLUDE_DIRS}
	${UCI_INCLUDE_DIRS}
	${LIBEVENT_INCLUDE_DIRS}
	${OPENSSL_INCLUDE_DIRS}
	${MOSQUITTO_INCLUDE_DIRS}
)
target_link_libraries(test_review_fixes pthread)
add_test(NAME review_fixes COMMAND test_review_fixes)

add_executable(bench_client_list
	${CMAKE_SOURCE_DIR}/test/bench_client_list.c
	util.c
	debug.c
	safe.c
	client_list.c
)
target_include_directories(bench_client_list PRIVATE
	${CMAKE_CURRENT_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/include
	${JSONC_INCLUDE_DIRS}
	${UCI_INCLUDE_DIRS}
	${LIBEVENT_INCLUDE_DIRS}
	${OPENSSL_INCLUDE_DIRS}
	${MOSQUITTO_INCLUDE_DIRS}
)
target_link_libraries(bench_client_list pthread)

set(src_apfreewifidog_no_main ${src_apfreewifidog})
list(REMOVE_ITEM src_apfreewifidog_no_main main.c)

set(src_test_ws ${src_apfreewifidog_no_main})
list(REMOVE_ITEM src_test_ws ws_thread.c)

set(src_test_mqtt ${src_apfreewifidog_no_main})
list(REMOVE_ITEM src_test_mqtt mqtt_thread.c)

set(_test_wrap_flags
	-Wl,--wrap=execvp
	-Wl,--wrap=popen
	-Wl,--wrap=fopen
	-Wl,--wrap=termination_handler
	-Wl,--wrap=uci_open_package
	-Wl,--wrap=uci_close_package
	-Wl,--wrap=uci_set_config_path_staged
	-Wl,--wrap=uci_commit_package_by_name
	-Wl,--wrap=uci_get_value
	-Wl,--wrap=uci_set_value
	-Wl,--wrap=uci_del_value
	-Wl,--wrap=uci_add_list_value
	-Wl,--wrap=uci_del_list_option
	-Wl,--wrap=mnl_socket_open
	-Wl,--wrap=mnl_socket_bind
	-Wl,--wrap=mnl_socket_sendto
	-Wl,--wrap=mnl_socket_recvfrom
	-Wl,--wrap=mnl_socket_close
)
if(HAVE_LIBBPF)
	list(APPEND _test_wrap_flags
		-Wl,--wrap=bpf_obj_get
		-Wl,--wrap=bpf_map_update_elem
		-Wl,--wrap=bpf_map_lookup_elem
		-Wl,--wrap=bpf_map_get_next_key
		-Wl,--wrap=libbpf_num_possible_cpus
	)
endif()

add_executable(test_core_fixes
	${CMAKE_SOURCE_DIR}/test/test_core_fixes.c
	${src_apfreewifidog_no_main}
	${fw_source}
)
target_include_directories(test_core_fixes PRIVATE
	${CMAKE_CURRENT_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/include
	${JSONC_INCLUDE_DIRS}
	${UCI_INCLUDE_DIRS}
	${LIBEVENT_INCLUDE_DIRS}
	${OPENSSL_INCLUDE_DIRS}
	${MOSQUITTO_INCLUDE_DIRS}
)
target_link_libraries(test_core_fixes PRIVATE
	${_test_wrap_flags}
	${common_libs}
	${fw_libs}
	${CURL_LIBRARIES}
)
add_test(NAME core_fixes COMMAND test_core_fixes)

add_executable(test_ws
	${CMAKE_SOURCE_DIR}/test/test_ws.c
	${src_test_ws}
	${fw_source}
)
target_include_directories(test_ws PRIVATE
	${CMAKE_CURRENT_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/include
	${JSONC_INCLUDE_DIRS}
	${UCI_INCLUDE_DIRS}
	${LIBEVENT_INCLUDE_DIRS}
	${OPENSSL_INCLUDE_DIRS}
	${MOSQUITTO_INCLUDE_DIRS}
)
target_link_libraries(test_ws PRIVATE
	${common_libs}
	${fw_libs}
	${CURL_LIBRARIES}
)
add_test(NAME ws COMMAND test_ws)

add_executable(test_mqtt
	${CMAKE_SOURCE_DIR}/test/test_mqtt.c
	${src_test_mqtt}
	${fw_source}
)
target_include_directories(test_mqtt PRIVATE
	${CMAKE_CURRENT_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/include
	${JSONC_INCLUDE_DIRS}
	${UCI_INCLUDE_DIRS}
	${LIBEVENT_INCLUDE_DIRS}
	${OPENSSL_INCLUDE_DIRS}
	${MOSQUITTO_INCLUDE_DIRS}
)
target_link_libraries(test_mqtt PRIVATE
	-Wl,--wrap=mosquitto_publish
	-Wl,--wrap=mosquitto_tls_set
	-Wl,--wrap=mosquitto_tls_insecure_set
	-Wl,--wrap=mosquitto_connect_async
	-Wl,--wrap=mosquitto_loop_start
	-Wl,--wrap=mosquitto_loop_forever
	${common_libs}
	${fw_libs}
	${CURL_LIBRARIES}
)
add_test(NAME mqtt COMMAND test_mqtt)

add_executable(test_protocol_contracts
	${CMAKE_SOURCE_DIR}/test/test_protocol_contracts.c
	${src_apfreewifidog_no_main}
	${fw_source}
)
target_include_directories(test_protocol_contracts PRIVATE
	${CMAKE_CURRENT_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/include
	${JSONC_INCLUDE_DIRS}
	${UCI_INCLUDE_DIRS}
	${LIBEVENT_INCLUDE_DIRS}
	${OPENSSL_INCLUDE_DIRS}
	${MOSQUITTO_INCLUDE_DIRS}
)
target_link_libraries(test_protocol_contracts PRIVATE
	${_test_wrap_flags}
	${common_libs}
	${fw_libs}
	${CURL_LIBRARIES}
)
add_test(NAME protocol_contracts COMMAND test_protocol_contracts)

set(src_test_prop_aw ${src_apfreewifidog_no_main})
list(REMOVE_ITEM src_test_prop_aw dns_snoop.c ws_thread.c)

add_executable(test_prop_aw
	${CMAKE_SOURCE_DIR}/test/test_prop_aw.c
	${src_test_prop_aw}
	${fw_source}
)
target_include_directories(test_prop_aw PRIVATE
	${CMAKE_CURRENT_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/include
	${JSONC_INCLUDE_DIRS}
	${UCI_INCLUDE_DIRS}
	${LIBEVENT_INCLUDE_DIRS}
	${OPENSSL_INCLUDE_DIRS}
	${MOSQUITTO_INCLUDE_DIRS}
)
target_link_libraries(test_prop_aw PRIVATE
	${_test_wrap_flags}
	${common_libs}
	${fw_libs}
	${CURL_LIBRARIES}
)
add_test(NAME prop_aw COMMAND test_prop_aw)

find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_test(
	NAME config_and_nft_lint
	COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/test/check_configs_and_nft.py ${CMAKE_SOURCE_DIR}
)
endif()
