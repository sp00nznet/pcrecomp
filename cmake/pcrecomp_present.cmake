# pcrecomp_present(<target>)
#
# Links runtime/present, the window (docs/PRESENT.md), into <target>: on
# Windows the Direct3D 11 and GDI presenter and the XInput pad; elsewhere the
# SDL2 one (SDL2 found with pkg-config; Emscripten brings its own with
# -sUSE_SDL=2). The title defines `present_title` and includes
# "present/present.h".
#
#   include(${PCRECOMP}/cmake/pcrecomp_present.cmake)
#   pcrecomp_present(mygame)
set(PCRECOMP_PRESENT_DIR "${CMAKE_CURRENT_LIST_DIR}/../runtime/present")

function(pcrecomp_present target)
  set(d "${PCRECOMP_PRESENT_DIR}")
  target_include_directories(${target} PRIVATE "${d}/..")
  if(WIN32)
    target_sources(${target} PRIVATE "${d}/present.c" "${d}/present_win.c" "${d}/present_d3d.c" "${d}/pad.c")
    target_link_libraries(${target} PRIVATE user32 gdi32 shell32 d3d11 dxgi dxguid)
  else()
    target_sources(${target} PRIVATE "${d}/present.c" "${d}/present_sdl.c")
    if(NOT EMSCRIPTEN)
      find_package(PkgConfig REQUIRED)
      pkg_check_modules(PCRECOMP_PRESENT_SDL2 REQUIRED IMPORTED_TARGET sdl2)
      target_link_libraries(${target} PRIVATE PkgConfig::PCRECOMP_PRESENT_SDL2 m)
    endif()
  endif()
endfunction()
