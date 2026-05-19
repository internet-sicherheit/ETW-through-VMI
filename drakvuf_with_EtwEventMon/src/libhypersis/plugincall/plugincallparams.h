/**
 * HypErSIS DRAKVUF Library (libHypersis)
 *
 * This DRAKVUF library was created in the HypErSIS research project.
 *
 * @author Alexander Schmitz  (schmitz@internet-sicherheit.de)
 * @author Artur Leinweber    (leinweber@internet-sicherheit.de)
 *
 * @copyright Institut für Internet-Sicherheit, Westfälische Hochschule
 *
 * @ref https://threatlab.if-is.net/hypersis
 *
 * HypErSIS DRAKVUF is a fork of the origin DRAKVUF VMI solution
 * by Tamas K Lengyel (github.com/tklengyel/drakvuf)
 */


#ifndef PLUGINCALLPARAMS_H
#define PLUGINCALLPARAMS_H

#include "plugincall.h"



class PluginCallHandlerParams_YaraScanner_ScanProcAddrSpace : public AbstractPluginCallHandlerParams
{
public:
    UINT32 pid;
public:
    ~PluginCallHandlerParams_YaraScanner_ScanProcAddrSpace(){}
};

class PluginCallHandlerParams_YaraScanner_ScanAllAddrSpaces : public AbstractPluginCallHandlerParams
{
public:
    ~PluginCallHandlerParams_YaraScanner_ScanAllAddrSpaces(){}
};


#endif  // PLUGINCALLPARAMS_H

