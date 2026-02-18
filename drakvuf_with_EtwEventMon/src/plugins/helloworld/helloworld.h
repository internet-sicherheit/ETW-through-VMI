#ifndef HELLOWORLD_H
#define HELLOWORLD_H

#include "plugins/plugins_ex.h"


class HelloWorld: public pluginex
{
public:
    HelloWorld(drakvuf_t drakvuf, output_format_t output);
};


#endif
