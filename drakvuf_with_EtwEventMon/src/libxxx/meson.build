libxxx_h = include_directories(
    '..', '../..'
)
libxxx = static_library('xxx',
    'logging/logger.cpp',
    'symbols/symbols.cpp',
    'trap/trapmanager.cpp',

    dependencies : deps,
    include_directories : libxxx_h,
    link_with : libdrakvuf
)
