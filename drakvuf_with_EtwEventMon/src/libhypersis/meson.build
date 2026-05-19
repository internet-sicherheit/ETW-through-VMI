libhypersis_h = include_directories(
    '..', '../..'
)
libhypersis = static_library('hypersis',
    'logging/logger.cpp',
    'symbols/symbols.cpp',
    'trap/trapmanager.cpp',
    'plugincall/plugincall.cpp',

    dependencies : deps,
    include_directories : libhypersis_h,
    link_with : libdrakvuf
)
