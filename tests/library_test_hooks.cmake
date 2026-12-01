# Fails if the installable library defines a test-only entry point.
#
# Tests link purify_test_support, the only target built with
# PURIFY_INTERNAL_TEST_SUPPORT. The installable purify target must carry none
# of the split-commitment prover, the split replay or the accumulation test
# hooks, even in a configuration that builds the tests.
foreach(required IN ITEMS TEST_NM TEST_LIBRARY)
    if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
        message(FATAL_ERROR "missing symbol-check input: ${required}")
    endif()
endforeach()

execute_process(
    COMMAND "${TEST_NM}" "${TEST_LIBRARY}"
    RESULT_VARIABLE nm_result
    OUTPUT_VARIABLE symbols
    ERROR_VARIABLE nm_error
)
if(NOT nm_result EQUAL 0)
    message(FATAL_ERROR "failed to inspect library symbols: ${nm_error}")
endif()
if(symbols STREQUAL "")
    message(FATAL_ERROR "no symbols listed for ${TEST_LIBRARY}")
endif()

foreach(hook IN ITEMS test_support split_public_commitments)
    string(FIND "${symbols}" "${hook}" hook_offset)
    if(NOT hook_offset EQUAL -1)
        message(FATAL_ERROR
            "installable library defines a test-only symbol matching '${hook}'"
        )
    endif()
endforeach()
