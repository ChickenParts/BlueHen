cmake_minimum_required(VERSION 3.28)
project(bluehen C)
include(CheckIncludeFile)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
option(BLUEHEN_SANITIZE "Address and undefined-behavior sanitizers" OFF)
set(BLUEHEN_LOOP "" CACHE STRING "Default event loop: epoll, kqueue, poll or select (empty: the best)")

add_compile_options(-Wall -Wextra -Werror)
if(BLUEHEN_SANITIZE)
	add_compile_options(-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
	add_link_options(-fsanitize=address,undefined)
endif()
find_package(Threads REQUIRED)

# ---- runtime ----
check_include_file(sys/epoll.h HAVE_EPOLL)
check_include_file(sys/event.h HAVE_KQUEUE)
set(loop_backends)
if(HAVE_EPOLL)
	list(APPEND loop_backends epoll)
endif()
if(HAVE_KQUEUE)
	list(APPEND loop_backends kqueue)
endif()
list(APPEND loop_backends poll select)
if(BLUEHEN_LOOP)
	if(NOT BLUEHEN_LOOP IN_LIST loop_backends)
		message(FATAL_ERROR "BLUEHEN_LOOP=${BLUEHEN_LOOP} is not one of: ${loop_backends}")
	endif()
	list(REMOVE_ITEM loop_backends ${BLUEHEN_LOOP})
	list(PREPEND loop_backends ${BLUEHEN_LOOP})
endif()
set(loop_table "// Generated: the event loop backends of this build, best first.\n")
set(rt_sources src/rt/loop.c src/rt/clock.c src/rt/unix.c)
foreach(b IN LISTS loop_backends)
	list(APPEND rt_sources src/rt/loop_${b}.c)
	string(APPEND loop_table "&bh_loop_${b},\n")
endforeach()
file(CONFIGURE OUTPUT ${CMAKE_BINARY_DIR}/gen/loop_table.h CONTENT "${loop_table}")
include_directories(include src)

add_library(bh_rt STATIC ${rt_sources})
target_include_directories(bh_rt PRIVATE ${CMAKE_BINARY_DIR}/gen)
target_compile_definitions(bh_rt PRIVATE _GNU_SOURCE)
target_link_libraries(bh_rt PUBLIC Threads::Threads)

# ---- protocol code: no system calls, nothing from src/rt, src/transport or daemon ----
set(core_sources src/core/hci.c src/core/adv.c src/core/discovery.c src/core/link.c src/core/ssp.c src/core/passkey.c)
add_library(bh_core STATIC ${core_sources})
set(proto_sources src/proto/l2cap.c src/proto/smp.c src/proto/sdp.c src/proto/att.c)
add_library(bh_proto STATIC ${proto_sources})
target_link_libraries(bh_proto PUBLIC bh_core)

# ---- cryptography: OpenSSL, for the daemon and the tests only ----
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
add_library(bh_crypto STATIC src/rt/crypto_openssl.c)
target_link_libraries(bh_crypto PUBLIC OpenSSL::Crypto)

# ---- transports ----
set(transport_sources src/transport/transport.c src/transport/h4.c src/transport/packet.c src/transport/linux.c
	src/transport/fd.c)
add_library(bh_transport STATIC ${transport_sources})
target_compile_definitions(bh_transport PRIVATE _GNU_SOURCE)
target_link_libraries(bh_transport PUBLIC bh_rt)

# ---- the daemon and its command line ----
set(BLUEHEN_EXTRA_SOURCES "" CACHE STRING "Port files compiled into bluehend; one defines bh_port_init()")
set(port_sources ${BLUEHEN_EXTRA_SOURCES})
if(NOT port_sources)
	set(port_sources daemon/port_none.c)
endif()
find_package(PkgConfig)
if(PKG_CONFIG_FOUND)
	pkg_check_modules(DBUS IMPORTED_TARGET dbus-1)
endif()
set(bluez_sources daemon/bluez_none.c)
if(DBUS_FOUND)
	set(bluez_sources daemon/bluez.c daemon/dbus_loop.c)
endif()
set(service_sources daemon/service.c daemon/device.c daemon/store.c)
add_executable(bluehend daemon/main.c ${service_sources} daemon/ctl.c ${bluez_sources} ${port_sources})
target_compile_definitions(bluehend PRIVATE _GNU_SOURCE)
target_link_libraries(bluehend PRIVATE bh_proto bh_core bh_crypto bh_transport bh_rt)
if(DBUS_FOUND)
	target_link_libraries(bluehend PRIVATE PkgConfig::DBUS)
endif()
add_executable(bluehenctl tools/bluehenctl.c)
target_compile_definitions(bluehenctl PRIVATE _GNU_SOURCE)
target_link_libraries(bluehenctl PRIVATE bh_rt)

# ---- the virtual controller ----
set(btsim_sources tools/btsim/btsim.c tools/btsim/scan.c tools/btsim/conn.c tools/btsim/sec.c tools/btsim/air.c)
add_library(bh_btsim STATIC ${btsim_sources})
target_include_directories(bh_btsim PUBLIC tools/btsim)
add_executable(btsim tools/btsim/main.c)
target_compile_definitions(btsim PRIVATE _GNU_SOURCE)
target_link_libraries(btsim PRIVATE bh_btsim bh_rt)

# ---- tests ----
enable_testing()
add_custom_target(check COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure -j 8
	WORKING_DIRECTORY ${CMAKE_BINARY_DIR} USES_TERMINAL VERBATIM)

# bh_test(name SOURCES ... [LIBS ...] [DEFS ...])
function(bh_test name)
	cmake_parse_arguments(T "" "" "SOURCES;LIBS;DEFS" ${ARGN})
	add_executable(${name} ${T_SOURCES})
	target_include_directories(${name} PRIVATE tests)
	target_compile_definitions(${name} PRIVATE _GNU_SOURCE ${T_DEFS})
	target_link_libraries(${name} PRIVATE ${T_LIBS})
	add_test(NAME ${name} COMMAND ${name})
	add_dependencies(check ${name})
endfunction()

# The core must stay usable where there is no C library, no floating point and little stack.
set(freestanding_flags -ffreestanding -fno-stack-protector -U_FORTIFY_SOURCE -O2 -Wframe-larger-than=1024 -Werror)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i.86")
	list(APPEND freestanding_flags -mno-sse -mno-mmx -mgeneral-regs-only)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
	list(APPEND freestanding_flags -mgeneral-regs-only)
endif()
add_custom_target(core_freestanding
	COMMAND ${CMAKE_COMMAND} -DCC=${CMAKE_C_COMPILER} -DNM=${CMAKE_NM} "-DFLAGS=${freestanding_flags}"
		"-DSOURCES=${core_sources};${proto_sources}" -DROOT=${CMAKE_SOURCE_DIR} -DOUT=${CMAKE_BINARY_DIR}/freestanding
		-P ${CMAKE_SOURCE_DIR}/cmake/freestanding.cmake
	VERBATIM)
add_dependencies(check core_freestanding)

# Mutation testing: each test program built again so that BH_MUTANT=id switches a check off.
set(mutants)
# bh_mutant_test(name SOURCES ... [LIBS ...])
function(bh_mutant_test name)
	cmake_parse_arguments(T "" "" "SOURCES;LIBS" ${ARGN})
	add_executable(${name}_mut EXCLUDE_FROM_ALL ${T_SOURCES} ${core_sources} ${proto_sources} tests/mutant.c)
	target_include_directories(${name}_mut PRIVATE tests)
	target_compile_definitions(${name}_mut PRIVATE _GNU_SOURCE)
	target_compile_options(${name}_mut PRIVATE -include ${CMAKE_SOURCE_DIR}/tests/mutant.h)
	target_link_libraries(${name}_mut PRIVATE ${T_LIBS})
	set(mutants ${mutants} ${name}_mut PARENT_SCOPE)
endfunction()

bh_test(test_clock SOURCES tests/test_clock.c LIBS bh_rt)
# The other clock source, used where C23's TIME_MONOTONIC is missing.
bh_test(test_clock_fallback SOURCES tests/test_clock.c src/rt/clock.c DEFS BH_CLOCK_FALLBACK)
bh_test(test_loop SOURCES tests/test_loop.c LIBS bh_rt)
# The pthread mapping of thread.h.
bh_test(test_loop_pthread SOURCES tests/test_loop.c ${rt_sources} DEFS BH_THREADS_PTHREAD LIBS Threads::Threads)
target_include_directories(test_loop_pthread PRIVATE ${CMAKE_BINARY_DIR}/gen)
bh_test(test_hci SOURCES tests/test_hci.c LIBS bh_core)
bh_mutant_test(test_hci SOURCES tests/test_hci.c)
bh_test(test_link SOURCES tests/test_link.c LIBS bh_core)
bh_mutant_test(test_link SOURCES tests/test_link.c)
bh_test(test_btsim SOURCES tests/test_btsim.c LIBS bh_btsim bh_core DEFS "BTSIM_BIN=\"$<TARGET_FILE:btsim>\"")
add_dependencies(test_btsim btsim)
bh_mutant_test(test_btsim SOURCES tests/test_btsim.c ${btsim_sources})
target_include_directories(test_btsim_mut PRIVATE tools/btsim)
target_compile_definitions(test_btsim_mut PRIVATE "BTSIM_BIN=\"$<TARGET_FILE:btsim>\"")
add_dependencies(test_btsim_mut btsim)
bh_test(test_adv SOURCES tests/test_adv.c LIBS bh_core)
bh_mutant_test(test_adv SOURCES tests/test_adv.c)
bh_test(test_discovery SOURCES tests/test_discovery.c LIBS bh_btsim bh_core)
bh_mutant_test(test_discovery SOURCES tests/test_discovery.c ${btsim_sources})
target_include_directories(test_discovery_mut PRIVATE tools/btsim)
bh_test(test_own_address SOURCES tests/test_own_address.c LIBS bh_btsim bh_core)
bh_mutant_test(test_own_address SOURCES tests/test_own_address.c ${btsim_sources})
target_include_directories(test_own_address_mut PRIVATE tools/btsim)
bh_test(test_air SOURCES tests/test_air.c LIBS bh_btsim)
bh_mutant_test(test_air SOURCES tests/test_air.c ${btsim_sources})
target_include_directories(test_air_mut PRIVATE tools/btsim)
bh_test(test_ssp SOURCES tests/test_ssp.c LIBS bh_btsim bh_proto bh_core)
bh_mutant_test(test_ssp SOURCES tests/test_ssp.c ${btsim_sources})
target_include_directories(test_ssp_mut PRIVATE tools/btsim)
bh_test(test_ssp_hostile SOURCES tests/test_ssp_hostile.c LIBS bh_proto bh_core)
bh_mutant_test(test_ssp_hostile SOURCES tests/test_ssp_hostile.c)
bh_test(test_l2cap SOURCES tests/test_l2cap.c LIBS bh_proto)
bh_mutant_test(test_l2cap SOURCES tests/test_l2cap.c)
bh_test(test_smp SOURCES tests/test_smp.c LIBS bh_btsim bh_proto bh_core bh_crypto)
bh_mutant_test(test_smp SOURCES tests/test_smp.c ${btsim_sources} src/rt/crypto_openssl.c LIBS OpenSSL::Crypto)
target_include_directories(test_smp_mut PRIVATE tools/btsim)
bh_test(test_sdp SOURCES tests/test_sdp.c LIBS bh_proto)
bh_mutant_test(test_sdp SOURCES tests/test_sdp.c)
bh_test(test_att SOURCES tests/test_att.c LIBS bh_proto)
bh_mutant_test(test_att SOURCES tests/test_att.c)
# build/fuzz_adv -max_total_time=60 (and fuzz_l2cap, fuzz_ssp, fuzz_smp, fuzz_sdp, fuzz_att, fuzz_store)
if(CMAKE_C_COMPILER_ID MATCHES "Clang")
	add_executable(fuzz_adv tests/fuzz_adv.c ${core_sources})
	target_compile_options(fuzz_adv PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
	target_link_options(fuzz_adv PRIVATE -fsanitize=fuzzer,address,undefined)
	add_dependencies(check fuzz_adv)
	add_executable(fuzz_l2cap tests/fuzz_l2cap.c ${core_sources} ${proto_sources})
	target_compile_options(fuzz_l2cap PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
	target_link_options(fuzz_l2cap PRIVATE -fsanitize=fuzzer,address,undefined)
	add_dependencies(check fuzz_l2cap)
	add_executable(fuzz_ssp tests/fuzz_ssp.c ${core_sources} ${proto_sources})
	target_compile_options(fuzz_ssp PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
	target_link_options(fuzz_ssp PRIVATE -fsanitize=fuzzer,address,undefined)
	add_dependencies(check fuzz_ssp)
	add_executable(fuzz_smp tests/fuzz_smp.c ${core_sources} ${proto_sources})
	target_compile_options(fuzz_smp PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
	target_link_options(fuzz_smp PRIVATE -fsanitize=fuzzer,address,undefined)
	add_dependencies(check fuzz_smp)
	foreach(f sdp att)
		add_executable(fuzz_${f} tests/fuzz_${f}.c ${core_sources} ${proto_sources})
		target_compile_options(fuzz_${f} PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
		target_link_options(fuzz_${f} PRIVATE -fsanitize=fuzzer,address,undefined)
		add_dependencies(check fuzz_${f})
	endforeach()
	add_executable(fuzz_store tests/fuzz_store.c daemon/store.c src/core/adv.c ${rt_sources})
	target_include_directories(fuzz_store PRIVATE daemon ${CMAKE_BINARY_DIR}/gen)
	target_compile_definitions(fuzz_store PRIVATE _GNU_SOURCE)
	target_compile_options(fuzz_store PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
	target_link_options(fuzz_store PRIVATE -fsanitize=fuzzer,address,undefined)
	target_link_libraries(fuzz_store PRIVATE Threads::Threads)
	add_dependencies(check fuzz_store)
endif()
bh_test(test_crypto SOURCES tests/test_crypto.c LIBS bh_crypto)
bh_mutant_test(test_crypto SOURCES tests/test_crypto.c src/rt/crypto_openssl.c LIBS OpenSSL::Crypto)
bh_test(test_transport SOURCES tests/test_transport.c LIBS bh_transport)
bh_mutant_test(test_transport SOURCES tests/test_transport.c ${transport_sources} LIBS bh_rt)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux") # the test watches what the transport frees
	target_link_options(test_transport PRIVATE -Wl,--wrap=free)
	target_link_options(test_transport_mut PRIVATE -Wl,--wrap=free)
endif()
bh_test(test_service SOURCES tests/test_service.c ${service_sources} LIBS bh_proto bh_core bh_crypto bh_transport bh_rt)
target_include_directories(test_service PRIVATE daemon)
# The whole service against other devices over btsim's air; the loop and the clock are the test's.
bh_test(test_device SOURCES tests/test_device.c ${service_sources}
	LIBS bh_btsim bh_proto bh_core bh_crypto bh_transport Threads::Threads)
target_include_directories(test_device PRIVATE daemon ${CMAKE_BINARY_DIR}/gen)
bh_mutant_test(test_device SOURCES tests/test_device.c ${service_sources} ${transport_sources} src/rt/unix.c
	src/rt/crypto_openssl.c ${btsim_sources} LIBS OpenSSL::Crypto Threads::Threads)
target_include_directories(test_device_mut PRIVATE daemon tools/btsim ${CMAKE_BINARY_DIR}/gen)
bh_test(test_store SOURCES tests/test_store.c daemon/store.c LIBS bh_core bh_rt)
target_include_directories(test_store PRIVATE daemon)
# The same with the pthread mapping of thread.h.
bh_test(test_store_pthread SOURCES tests/test_store.c daemon/store.c ${rt_sources} DEFS BH_THREADS_PTHREAD
	LIBS bh_core Threads::Threads)
target_include_directories(test_store_pthread PRIVATE daemon ${CMAKE_BINARY_DIR}/gen)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux") # the test watches what the store frees
	target_link_options(test_store PRIVATE -Wl,--wrap=free)
	target_link_options(test_store_pthread PRIVATE -Wl,--wrap=free)
endif()
add_test(NAME test_daemon COMMAND sh ${CMAKE_SOURCE_DIR}/tests/test_daemon.sh
	$<TARGET_FILE:btsim> $<TARGET_FILE:bluehend> $<TARGET_FILE:bluehenctl> $<TARGET_FILE:fd_exec>)
set_tests_properties(test_daemon PROPERTIES TIMEOUT 120)
add_executable(fd_exec tests/fd_exec.c)
target_compile_definitions(fd_exec PRIVATE _GNU_SOURCE)
add_dependencies(check btsim bluehend bluehenctl fd_exec)
if(DBUS_FOUND)
	add_executable(dbus_client tests/dbus_client.c)
	target_link_libraries(dbus_client PRIVATE PkgConfig::DBUS)
	add_test(NAME test_bluez COMMAND sh ${CMAKE_SOURCE_DIR}/tests/test_bluez.sh $<TARGET_FILE:btsim>
		$<TARGET_FILE:bluehend> $<TARGET_FILE:bluehenctl> $<TARGET_FILE:dbus_client>)
	set_tests_properties(test_bluez PROPERTIES TIMEOUT 120)
	add_dependencies(check dbus_client)
endif()

# Our stack up to L2CAP, for the interop tests.
add_executable(l2cap_host tests/interop/l2cap_host.c daemon/port_none.c)
target_compile_definitions(l2cap_host PRIVATE _GNU_SOURCE)
target_link_libraries(l2cap_host PRIVATE bh_proto bh_transport bh_rt)
add_dependencies(check l2cap_host)
# And up to classic pairing.
add_executable(ssp_host tests/interop/ssp_host.c daemon/port_none.c)
target_compile_definitions(ssp_host PRIVATE _GNU_SOURCE)
target_link_libraries(ssp_host PRIVATE bh_core bh_transport bh_rt bh_crypto)
add_dependencies(check ssp_host)
# And up to LE pairing.
add_executable(smp_host tests/interop/smp_host.c daemon/port_none.c)
target_compile_definitions(smp_host PRIVATE _GNU_SOURCE)
target_link_libraries(smp_host PRIVATE bh_proto bh_core bh_transport bh_rt bh_crypto)
add_dependencies(check smp_host)

# And the daemon's whole service, without its front ends.
add_executable(dev_host tests/interop/dev_host.c ${service_sources} daemon/port_none.c)
target_include_directories(dev_host PRIVATE daemon)
target_compile_definitions(dev_host PRIVATE _GNU_SOURCE)
target_link_libraries(dev_host PRIVATE bh_proto bh_core bh_crypto bh_transport bh_rt)
add_dependencies(check dev_host)

# And up to SDP and GATT.
add_executable(svc_host tests/interop/svc_host.c daemon/port_none.c)
target_compile_definitions(svc_host PRIVATE _GNU_SOURCE)
target_link_libraries(svc_host PRIVATE bh_proto bh_core bh_transport bh_rt)
add_dependencies(check svc_host)

# Against Bumble, an independent stack (tests/interop/README.md). `check` does not need it.
set(BLUEHEN_BUMBLE "" CACHE PATH "Python environment with Bumble, for the interop target")
if(BLUEHEN_BUMBLE)
	add_custom_target(interop
		COMMAND sh ${CMAKE_SOURCE_DIR}/tests/interop/run.sh ${BLUEHEN_BUMBLE}
			$<TARGET_FILE:btsim> $<TARGET_FILE:bluehend> $<TARGET_FILE:bluehenctl>
			$<TARGET_FILE:l2cap_host> $<TARGET_FILE:ssp_host>
			$<TARGET_FILE:smp_host> $<TARGET_FILE:svc_host>
			$<TARGET_FILE:dev_host>
		DEPENDS btsim bluehend bluehenctl l2cap_host ssp_host smp_host svc_host dev_host USES_TERMINAL VERBATIM)
else()
	add_custom_target(interop
		COMMAND ${CMAKE_COMMAND} -E echo
			"interop: configure with -DBLUEHEN_BUMBLE=<Python environment with Bumble>, see tests/interop/README.md"
		COMMAND ${CMAKE_COMMAND} -E false
		VERBATIM)
endif()

set(mutant_files)
foreach(m IN LISTS mutants)
	list(APPEND mutant_files $<TARGET_FILE:${m}>)
endforeach()
add_custom_target(mutate
	COMMAND sh ${CMAKE_SOURCE_DIR}/cmake/mutate.sh ${CMAKE_SOURCE_DIR}/src/core/bound.h ${mutant_files}
	DEPENDS ${mutants} USES_TERMINAL VERBATIM)
