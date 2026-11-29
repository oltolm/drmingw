if (CMAKE_SIZEOF_VOID_P EQUAL 4 AND CMAKE_C_COMPILER_ID STREQUAL GNU)
    # Build import library separately, to deal with MinGW issues

    add_library (mgwhelp MODULE mgwhelp32exp.def)

    set (MGWHELP_IMPLIB ${CMAKE_ARCHIVE_OUTPUT_DIRECTORY}/libmgwhelp.dll.a)
    add_custom_command (
        OUTPUT ${MGWHELP_IMPLIB}
        COMMAND ${CMAKE_DLLTOOL} --output-lib ${MGWHELP_IMPLIB} --dllname mgwhelp.dll --kill-at --input-def ${CMAKE_CURRENT_SOURCE_DIR}/mgwhelp32imp.def
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/mgwhelp32imp.def
    )
    add_custom_target (libmgwhelp_implib DEPENDS mgwhelp ${MGWHELP_IMPLIB})
    add_library (mgwhelp_implib INTERFACE IMPORTED GLOBAL)
    target_link_libraries (mgwhelp_implib INTERFACE ${MGWHELP_IMPLIB})
    install (FILES ${MGWHELP_IMPLIB} DESTINATION lib)
else ()
    add_library (mgwhelp SHARED mgwhelp64.def)
    add_library (mgwhelp_implib ALIAS mgwhelp)
endif ()

target_sources (mgwhelp PRIVATE
    dwarf_find.cpp
    dwarf_pe.cpp
    mgwhelp.cpp
    version.rc
)

if(ENABLE_DBGHELPMS)
# mgwhelp resolves DWARF and PE exports itself and forwards everything else to a
# real dbghelp. Import that under a private name rather than dbghelp.dll: a file
# called dbghelp.dll in an application directory shadows the OS copy for the whole
# process, and system components that bind to dbghelp -- dbgeng.dll among them --
# then fail to load against an older one. Shipping the forward target under its own
# name keeps the OS dbghelp untouched.
set (MGWHELP_DBGHELP_DLL "dbghelpms.dll" CACHE STRING
     "File name of the dbghelp implementation mgwhelp forwards to")

set (MGWHELP_DBGHELP_DEF "${CMAKE_CURRENT_SOURCE_DIR}/dbghelp.def")
set (MGWHELP_DBGHELP_DLLTOOL_FLAGS)
if (CMAKE_SIZEOF_VOID_P EQUAL 4)
    # 32-bit callers reference stdcall names, such as _SymInitialize@12, while
    # dbghelp exports them undecorated.  Decorate dbghelp.def's names, taking
    # the decorations from mgwhelp32imp.def, and have dlltool --kill-at map
    # them back.
    set_property (DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        ${CMAKE_CURRENT_SOURCE_DIR}/dbghelp.def
        ${CMAKE_CURRENT_SOURCE_DIR}/mgwhelp32imp.def
    )
    file (STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/dbghelp.def _dbghelp_lines)
    file (STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/mgwhelp32imp.def _mgwhelp32_lines)
    set (_dbghelp32_def "EXPORTS\n")
    foreach (_line IN LISTS _dbghelp_lines)
        string (STRIP "${_line}" _name)
        if (_name STREQUAL "" OR _name MATCHES "^;" OR _name STREQUAL "EXPORTS")
            continue ()
        endif ()
        set (_decorated)
        foreach (_line32 IN LISTS _mgwhelp32_lines)
            string (STRIP "${_line32}" _line32)
            if (_line32 MATCHES "^${_name}@[0-9]+$")
                set (_decorated "${_line32}")
                break ()
            endif ()
        endforeach ()
        if (NOT _decorated)
            message (FATAL_ERROR "dbghelp.def: ${_name} has no stdcall decoration in mgwhelp32imp.def")
        endif ()
        string (APPEND _dbghelp32_def "${_decorated}\n")
    endforeach ()
    set (MGWHELP_DBGHELP_DEF "${CMAKE_CURRENT_BINARY_DIR}/dbghelp32.def")
    file (CONFIGURE OUTPUT ${MGWHELP_DBGHELP_DEF} CONTENT "${_dbghelp32_def}" @ONLY)
    set (MGWHELP_DBGHELP_DLLTOOL_FLAGS --kill-at)
endif ()

set (MGWHELP_DBGHELP_IMPLIB "${CMAKE_CURRENT_BINARY_DIR}/libmgwdbghelp.a")
add_custom_command (
    OUTPUT ${MGWHELP_DBGHELP_IMPLIB}
    COMMAND ${CMAKE_DLLTOOL}
            --dllname ${MGWHELP_DBGHELP_DLL}
            ${MGWHELP_DBGHELP_DLLTOOL_FLAGS}
            --input-def ${MGWHELP_DBGHELP_DEF}
            --output-lib ${MGWHELP_DBGHELP_IMPLIB}
    DEPENDS ${MGWHELP_DBGHELP_DEF}
    COMMENT "Generating import library for ${MGWHELP_DBGHELP_DLL}"
    VERBATIM
)
add_custom_target (mgwhelp_dbghelp_implib DEPENDS ${MGWHELP_DBGHELP_IMPLIB})
add_dependencies (mgwhelp mgwhelp_dbghelp_implib)
endif()

target_link_libraries (mgwhelp PRIVATE
    common
    dwarf
    libiberty
    "$<IF:$<BOOL:${ENABLE_DBGHELPMS}>,${MGWHELP_DBGHELP_IMPLIB},dbghelp>"
    dwarfstack
)

set_target_properties (mgwhelp PROPERTIES
    PREFIX ""
)


add_custom_command (
    TARGET mgwhelp
    POST_BUILD
    COMMAND ${CMAKE_COMMAND} -DCMAKE_OBJDUMP=${CMAKE_OBJDUMP} -DTARGET=$<TARGET_FILE:mgwhelp> -P ${PROJECT_SOURCE_DIR}/cmake/CheckDependencies.cmake
    VERBATIM
)


install (TARGETS mgwhelp LIBRARY DESTINATION bin)


# Bundle DbgHelp and SymSrv DLLs
if (WINDBG_FOUND)
    if (ENABLE_DBGHELPMS)
        # Ship dbghelp under the name mgwhelp imports it by, so it doesn't
        # shadow the OS copy.
        install (
            FILES "${WINDBG_DIR}/dbghelp.dll"
            DESTINATION bin
            RENAME ${MGWHELP_DBGHELP_DLL}
        )
    else ()
        install (
            FILES "${WINDBG_DIR}/dbghelp.dll"
            DESTINATION bin
        )
    endif ()
    install (
        FILES
            "${WINDBG_DIR}/symsrv.dll"
            "${WINDBG_DIR}/symsrv.yes"
        DESTINATION bin
    )
    if (EXISTS "${WINDBG_DIR}/dbgcore.dll")
        install (
            FILES
                "${WINDBG_DIR}/dbgcore.dll"
            DESTINATION bin
        )
    endif ()
endif ()
