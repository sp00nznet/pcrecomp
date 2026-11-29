# pcrecomp_gpu3d(<target>)
#
# Links runtime/gpu3d (docs/GPU3D.md) into <target>: the 3D of a DirectX 3-6
# game drawn with Direct3D 11 at the window's size. Windows only. The title
# includes "gpu3d/gpu3d.h".
#
#   include(${PCRECOMP}/cmake/pcrecomp_gpu3d.cmake)
#   pcrecomp_gpu3d(mygame)
set(PCRECOMP_GPU3D_DIR "${CMAKE_CURRENT_LIST_DIR}/../runtime/gpu3d")

function(pcrecomp_gpu3d target)
  target_include_directories(${target} PRIVATE "${PCRECOMP_GPU3D_DIR}/..")
  target_sources(${target} PRIVATE "${PCRECOMP_GPU3D_DIR}/gpu3d.c")
  target_link_libraries(${target} PRIVATE d3d11 dxgi dxguid user32)
endfunction()
