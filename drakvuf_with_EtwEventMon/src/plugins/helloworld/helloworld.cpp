
#include "helloworld.h"

HelloWorld::HelloWorld(drakvuf_t drakvuf, output_format_t output): pluginex(drakvuf, output)
{
    PRINT_DEBUG("[HelloWorld] Hello World!\n");
}
