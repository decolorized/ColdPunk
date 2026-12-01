# ColdPunk bootloader marker (0.3.28, docs/efuse_counter.md): a string the
# firmware finds in the bootloader image and that says whether this
# bootloader was built with anti-rollback. ESP-IDF adds every directory of
# bootloader_components/ to the bootloader build; "-u" keeps the hook (the
# bootloader's hooks are weak symbols the linker would drop otherwise).
idf_component_register(SRCS "cp_mark.c")
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u bootloader_hooks_include")
