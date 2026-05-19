/**
 * HypErSIS DRAKVUF ETW Event Monitoring Plugin (EtwEventMon)
 *
 * This DRAKVUF plugin was created in the HypErSIS research project.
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


#include "etweventmonprocessor.h"

#include "etweventmonconfiginterpreter.h"

#include "libhypersis/plugincall/plugincall.h"
#include "libhypersis/plugincall/plugincallid.h"
#include "libhypersis/plugincall/plugincallparams.h"



EtwEventMonProcessor::EtwEventMonProcessor (
    MODIFY MAN Drakvuf*     drak,
    MODIFY MAN TrapManager* trapManager,
    IN     OPT const CppStr& configFilePathName,
    MODIFY MAN EtwProviderClassManager*           providerClassManager,
    MODIFY MAN EtwProviderEnableCallbackInjector* providerEnableCallbackInjector,
    MODIFY OPT FILE*        binaryOutStream,
    IN     OPT OutputFormat resultPrintFormat,
    IN     OPT BOOL         noBuffering,
    IN     OPT BOOL         printUnusedFields,
    MODIFY OPT EtwEventIdBuffer* eventIdBuffer,
    MODIFY OPT Map<Pair<UINT32, VirtAddr64>, GUID>* providerHandleZeroingProtectionMap,
    IN     OPT BOOL                                 providerHandleZeroingProtectionWarning
) THROWS(ConfigException)
: drakvuf(drak), vmiLock(drak), trapManager(trapManager), eventHeaderPool(4096), eventPayloadPool(4096)
{
    this->initialized = false;

    this->providerClassManager           = providerClassManager;
    this->providerEnableCallbackInjector = providerEnableCallbackInjector;

    this->eventIdBuffer = eventIdBuffer;

    this->providerHandleZeroingProtectionMap     = providerHandleZeroingProtectionMap;
    this->providerHandleZeroingProtectionWarning = providerHandleZeroingProtectionWarning;

    this->binaryOutStream = binaryOutStream;
    this->noBuffering     = noBuffering;

    this->resultPrintFormat = resultPrintFormat;
    this->printUnusedFields = printUnusedFields;

    EtwEventMonConfigInterpreter configInterpreter(
        this->program,
        this->signedNumbers,
        this->signedNumbersSets,
        this->unsignedNumbers,
        this->unsignedNumbersSets,
        this->guids,
        this->guidsSets,
        this->strings8,
        this->strings8Sets,
        this->strings16,
        this->strings16Sets,
        this->flagFields,
        this->initCodeStartIndex,
        this->extractionCodeStartIndex
    );

    configInterpreter.processConfig(configFilePathName) THROWS(ConfigException);

    if (this->initCodeStartIndex == UNDEFINED8)
    {
        this->initialized = true;
    }

    LOG_DEBUG_OBJ(configInterpreter, VERBOSITY_2);

    this->capturedEventCount = 0;
    this->writtenEventCount  = 0;
    this->faultyEventCount   = 0;
}



VOID EtwEventMonProcessor::initialize(INOUT TrapInfo* trapInformation)
{
    if (!(this->initialized))
    {
        this->trapInfo = trapInformation;
        this->pid      = trapInformation->proc_data.pid;

        this->programCounter = this->initCodeStartIndex;

        try
        {
            while (this->programCounter != STATUS_INIT_COMPLETE)
            {
                if (this->programCounter == 0 || this->programCounter >= this->program.size())
                {
                    if (this->programCounter == STATUS_NULL)
                        throw ExecutionException("Invalid Jump: Jump to null address", this->programCounter);
                    if (this->programCounter == STATUS_ABORT_SUPPRESS)
                        throw ExecutionException("Invalid Instruction: ABORT is not allowed in the initialization routine (use INIT_COMPLETE to finish initialization routine)", this->programCounter);
                    if (this->programCounter >= STATUS_WRITE_EVENT)
                        throw ExecutionException("Invalid Instruction: WRITE_EVENT is not allowed in the initialization routine", this->programCounter);
                    if (this->programCounter == this->program.size())
                        throw ExecutionException("Invalid Program End: initialization routine ends without INIT_COMPLETE", this->programCounter);
                    if (this->programCounter > this->program.size())
                        throw ExecutionException("Invalid Jump: Jump to an invalid address", this->programCounter);
                }

                EtwEventMonInstruction instruction = this->program[this->programCounter];
                if (instruction.operation > __BEGIN_EVENT_SPECIFIC_INSTRUCTIONS &&
                    instruction.operation < __END_EVENT_SPECIFIC_INSTRUCTIONS)
                    throw ExecutionException("Invalid Instruction: This instruction is not allowed in the initialization routine", this->programCounter);

                this->programCounter = this->executeInstruction(instruction, this->programCounter) THROWS(ExecutionException, RunTimeException);
            }
            this->initialized = true;
        }
        catch (const RunTimeException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch (const ExecutionException& caughtException)
        {
            LOG_ERROR_EXCEPTION(caughtException);
        }
    }
}



BOOL EtwEventMonProcessor::execute(INOUT TrapInfo*        trapInformation,
                                   IN    ExtractionMethod extractionMethod,
                                   IN    TIME64           interceptionTimestamp,
                                   OUT   BOOL&            suppressInterceptedApiCall)
                                   THROWS(PageFaultRequestedException)
{
    BOOL eventWritten = false;


    if (this->initialized && (extractionMethod != EXTRACTION_METHOD__KM__ETW_WRITE_EX__64 || this->eventIdBuffer == nullptr || this->eventIdBuffer->isInitialized()))
    {
        this->trapInfo = trapInformation;
        this->pid      = trapInformation->proc_data.pid;

        this->event.reset(this->capturedEventCount, this->writtenEventCount, extractionMethod, interceptionTimestamp);
        this->programCounter = this->extractionCodeStartIndex;

        this->eventHeaderPool.clear();
        this->eventPayloadPool.clear();

        this->kpcrAddr     = NULLADDR64;
        this->kprcbAddr    = NULLADDR64;
        this->eThreadAddr  = NULLADDR64;
        this->eProcessAddr = NULLADDR64;

        this->eventDescriptor.eventID = 0;

        try
        {
            while (this->programCounter > STATUS_NULL &&
                   this->programCounter < STATUS_END)
            {
                if (this->programCounter == 0 || this->programCounter >= this->program.size())
                {
                    if (this->programCounter == STATUS_NULL)
                        throw ExecutionException("Invalid Jump: Jump to null address", this->programCounter);
                    if (this->programCounter == this->program.size())
                        throw ExecutionException("Invalid Program End: Program ends without writing the event or aborting", this->programCounter);
                    if (this->programCounter > this->program.size())
                        throw ExecutionException("Invalid Jump: Jump to an invalid address", this->programCounter);
                }

                this->programCounter = this->executeInstruction(this->program[this->programCounter], this->programCounter) THROWS(ExecutionException, RunTimeException);
            }
            if (this->programCounter >= STATUS_END)
            {
                if (this->programCounter == STATUS_ABORT)
                {
                    eventWritten = false;
                }
                else if (this->programCounter == STATUS_ABORT_SUPPRESS)
                {
                    eventWritten = false;
                    suppressInterceptedApiCall = true;
                }
                else if (this->programCounter == STATUS_WRITE_EVENT)
                {
                    this->writeEvent();
                    eventWritten = true;
                }
                else if (this->programCounter == STATUS_WRITE_EVENT_SUPPRESS)
                {
                    this->writeEvent();
                    eventWritten = true;
                    suppressInterceptedApiCall = true;
                }
                else if (this->programCounter == STATUS_DETERMINE_ALL_WRITE_EVENT)
                {
                    this->determineAll() THROWS(VmiException, SymbolException, RunTimeException);
                    this->writeEvent();
                    eventWritten = true;
                }
                else if (this->programCounter == STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS)
                {
                    this->determineAll() THROWS(VmiException, SymbolException, RunTimeException);
                    this->writeEvent();
                    eventWritten = true;
                    suppressInterceptedApiCall = true;
                }
                else if (this->programCounter == STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT)
                {
                    this->determineAllViaDrak() THROWS(VmiException, SymbolException, RunTimeException);
                    this->writeEvent();
                    eventWritten = true;
                }
                else if (this->programCounter == STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS)
                {
                    this->determineAllViaDrak() THROWS(VmiException, SymbolException, RunTimeException);
                    this->writeEvent();
                    eventWritten = true;
                    suppressInterceptedApiCall = true;
                }

                if (eventWritten && extractionMethod == EXTRACTION_METHOD__KM__ETW_WRITE_EX__64 && this->eventIdBuffer != nullptr)
                {
                    try
                    {
                        VirtAddr64 eventIdAddr = this->eventIdBuffer->writeEventID(this->writtenEventCount - 1) THROWS(VmiException, EtwEventIdException);

                        VmiStatus status = vmi_write_64_va(this->vmiLock, this->trapInfo->regs->rsp + 40, SYSTEM_PROCESS, &eventIdAddr);
                        if (status != VMI_SUCCESS)
                        {
                            throw VmiException("Could not write ActivityId argument of EtwWriteEx function.", this->trapInfo->regs->rsp + 40);
                        }
                    }
                    catch (const EtwEventIdException& caughtException)
                    {
                        LOG_WARNING_EXCEPTION(caughtException);
                    }
                    catch (const VmiException& caughtException)
                    {
                        LOG_WARNING_EXCEPTION(caughtException);
                    }
                }
            }
        }
        catch (const VmiException& caughtException)
        {
            this->faultyEventCount++;

            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch (const ExecutionException& caughtException)
        {
            this->faultyEventCount++;

            LOG_ERROR_EXCEPTION(caughtException);
        }
        catch (const RunTimeException& caughtException)
        {
            this->faultyEventCount++;

            LOG_ERROR_EXCEPTION(caughtException);
        }

        this->capturedEventCount++;
    }

    return eventWritten;
}


BOOL EtwEventMonProcessor::isInitialized() const
{
    return this->initialized;
}


UINT8 EtwEventMonProcessor::executeInstruction(IN EtwEventMonInstruction& instruction, IN UINT8 currentProgramCounter)
THROWS(ExecutionException, RunTimeException, PageFaultRequestedException)
{
    try
    {
    switch (instruction.operation)
    {
    /* Basic Control */
    case NOP:
        return currentProgramCounter + 1;
        break;
    case JUMP:
        return instruction.firstParamIndex;
        break;
    case ABORT:
        return STATUS_ABORT;
        break;
    case ABORT_SUPPRESS:
        return STATUS_ABORT_SUPPRESS;
        break;


    /* Basic Printing */
    case PRINT_MESSAGE:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printMessage(this->strings8[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;

    case VALUE_PRINT_SIGNED_NUMBER:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printSignedNumber(this->signedNumbers[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_UNSIGNED_NUMBER:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->unsignedNumbers[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_GUID:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printGUID(this->guids[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_STRING8:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printString8(this->strings8[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_STRING16:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printString16(this->strings16[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_FLAGS:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printFlagField(this->flagFields[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;

    case SET_PRINT_SIGNED_NUMBER:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printSignedNumberSet(this->signedNumbersSets[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case SET_PRINT_UNSIGNED_NUMBER:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumberSet(this->unsignedNumbersSets[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case SET_PRINT_GUID:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printGUIDSet(this->guidsSets[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case SET_PRINT_STRING8:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printString8Set(this->strings8Sets[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case SET_PRINT_STRING16:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printString16Set(this->strings16Sets[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;

    case VALUE_PRINT_UNSIGNED_NUMBER_BOOL:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printBoolean(this->unsignedNumbers[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_UNSIGNED_NUMBER_LEVEL:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printLevel(this->unsignedNumbers[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_UNSIGNED_NUMBER_EXTR_METH:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printExtractionMethod(this->unsignedNumbers[instruction.firstParamIndex], instruction.secondParamIndex != UNDEFINED8 ? this->strings8[instruction.secondParamIndex] : "");
        return currentProgramCounter + 1;
        break;

    case PRINT_EVENT:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printEvent();
        return currentProgramCounter + 1;
        break;

    case PRINT_STATE:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printState();
        return currentProgramCounter + 1;
        break;
    case PRINT_PROGRAM:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printProgram();
        return currentProgramCounter + 1;
        break;


    /* Basic Operations */
    case VALUE_ASSIGN_SIGNED_NUMBER:
        this->signedNumbers[instruction.firstParamIndex] = this->signedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_UNSIGNED_NUMBER:
        this->unsignedNumbers[instruction.firstParamIndex] = this->unsignedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_GUID:
        this->guids[instruction.firstParamIndex] = this->guids[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_STRING8:
        this->strings8[instruction.firstParamIndex] = this->strings8[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_STRING16:
        this->strings16[instruction.firstParamIndex] = this->strings16[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;

    case SET_ASSIGN_SIGNED_NUMBER:
        this->signedNumbersSets[instruction.firstParamIndex] = this->signedNumbersSets[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case SET_ASSIGN_UNSIGNED_NUMBER:
        this->unsignedNumbersSets[instruction.firstParamIndex] = this->unsignedNumbersSets[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case SET_ASSIGN_GUID:
        this->guidsSets[instruction.firstParamIndex] = this->guidsSets[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case SET_ASSIGN_STRING8:
        this->strings8Sets[instruction.firstParamIndex] = this->strings8Sets[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case SET_ASSIGN_STRING16:
        this->strings16Sets[instruction.firstParamIndex] = this->strings16Sets[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;

    case SET_CLEAR_SIGNED_NUMBER:
        this->signedNumbersSets[instruction.firstParamIndex].clear();
        return currentProgramCounter + 1;
        break;
    case SET_CLEAR_UNSIGNED_NUMBER:
        this->unsignedNumbersSets[instruction.firstParamIndex].clear();
        return currentProgramCounter + 1;
        break;
    case SET_CLEAR_GUID:
        this->guidsSets[instruction.firstParamIndex].clear();
        return currentProgramCounter + 1;
        break;
    case SET_CLEAR_STRING8:
        this->strings8Sets[instruction.firstParamIndex].clear();
        return currentProgramCounter + 1;
        break;
    case SET_CLEAR_STRING16:
        this->strings16Sets[instruction.firstParamIndex].clear();
        return currentProgramCounter + 1;
        break;

    case SET_INSERT_SIGNED_NUMBER:
        this->signedNumbersSets[instruction.firstParamIndex].insert(this->signedNumbers[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_UNSIGNED_NUMBER:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->unsignedNumbers[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_GUID:
        this->guidsSets[instruction.firstParamIndex].insert(this->guids[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_STRING8:
        this->strings8Sets[instruction.firstParamIndex].insert(this->strings8[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_STRING16:
        this->strings16Sets[instruction.firstParamIndex].insert(this->strings16[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;

    case SET_REMOVE_SIGNED_NUMBER:
        this->signedNumbersSets[instruction.firstParamIndex].erase(this->signedNumbers[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_UNSIGNED_NUMBER:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->unsignedNumbers[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_GUID:
        this->guidsSets[instruction.firstParamIndex].erase(this->guids[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_STRING8:
        this->strings8Sets[instruction.firstParamIndex].erase(this->strings8[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_STRING16:
        this->strings16Sets[instruction.firstParamIndex].erase(this->strings16[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;

    case SET_MERGE_SIGNED_NUMBER:
        this->signedNumbersSets[instruction.firstParamIndex].merge(this->signedNumbersSets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_MERGE_UNSIGNED_NUMBER:
        this->unsignedNumbersSets[instruction.firstParamIndex].merge(this->unsignedNumbersSets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_MERGE_GUID:
        this->guidsSets[instruction.firstParamIndex].merge(this->guidsSets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_MERGE_STRING8:
        this->strings8Sets[instruction.firstParamIndex].merge(this->strings8Sets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_MERGE_STRING16:
        this->strings16Sets[instruction.firstParamIndex].merge(this->strings16Sets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;

    case SET_DIFF_SIGNED_NUMBER:
        for (const SINT64& element : this->signedNumbersSets[instruction.secondParamIndex])
        {
            this->signedNumbersSets[instruction.firstParamIndex].erase(element);
        }
        return currentProgramCounter + 1;
        break;
    case SET_DIFF_UNSIGNED_NUMBER:
        for (const UINT64& element : this->unsignedNumbersSets[instruction.secondParamIndex])
        {
            this->unsignedNumbersSets[instruction.firstParamIndex].erase(element);
        }
        return currentProgramCounter + 1;
        break;
    case SET_DIFF_GUID:
        for (const GUID& element : this->guidsSets[instruction.secondParamIndex])
        {
            this->guidsSets[instruction.firstParamIndex].erase(element);
        }
        return currentProgramCounter + 1;
        break;
    case SET_DIFF_STRING8:
        for (const CppStr8& element : this->strings8Sets[instruction.secondParamIndex])
        {
            this->strings8Sets[instruction.firstParamIndex].erase(element);
        }
        return currentProgramCounter + 1;
        break;
    case SET_DIFF_STRING16:
        for (const CppStr16& element : this->strings16Sets[instruction.secondParamIndex])
        {
            this->strings16Sets[instruction.firstParamIndex].erase(element);
        }
        return currentProgramCounter + 1;
        break;

    case SET_INTERSECT_SIGNED_NUMBER:
        this->signedNumbersSets[instruction.firstParamIndex] = intersect(this->signedNumbersSets[instruction.firstParamIndex], this->signedNumbersSets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INTERSECT_UNSIGNED_NUMBER:
        this->unsignedNumbersSets[instruction.firstParamIndex] = intersect(this->unsignedNumbersSets[instruction.firstParamIndex], this->unsignedNumbersSets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INTERSECT_GUID:
        this->guidsSets[instruction.firstParamIndex] = intersect(this->guidsSets[instruction.firstParamIndex], this->guidsSets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INTERSECT_STRING8:
        this->strings8Sets[instruction.firstParamIndex] = intersect(this->strings8Sets[instruction.firstParamIndex], this->strings8Sets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INTERSECT_STRING16:
        this->strings16Sets[instruction.firstParamIndex] = intersect(this->strings16Sets[instruction.firstParamIndex], this->strings16Sets[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;

    case VALUE_ASSIGN_FLAGS:
        this->flagFields[instruction.firstParamIndex] = this->flagFields[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_COMBINE_FLAGS:
        this->flagFields[instruction.firstParamIndex] |= this->flagFields[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_ERASE_FLAGS:
        this->flagFields[instruction.firstParamIndex] ^= this->flagFields[instruction.firstParamIndex] & this->flagFields[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_CLEAR_ALL_FLAGS:
        this->flagFields[instruction.firstParamIndex] = 0ULL;
        return currentProgramCounter + 1;
        break;
    case VALUE_SET_ALL_FLAGS:
        this->flagFields[instruction.firstParamIndex] = 0xFFFFFFFF'FFFFFFFFULL;
        return currentProgramCounter + 1;
        break;


    /* Basic Arithmetic */
    case VALUE_ADD_SIGNED_NUMBER:
        this->signedNumbers[instruction.firstParamIndex] += this->signedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_ADD_UNSIGNED_NUMBER:
        this->unsignedNumbers[instruction.firstParamIndex] += this->unsignedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_SUB_SIGNED_NUMBER:
        this->signedNumbers[instruction.firstParamIndex] -= this->signedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_SUB_UNSIGNED_NUMBER:
        this->unsignedNumbers[instruction.firstParamIndex] -= this->unsignedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_MUL_SIGNED_NUMBER:
        this->signedNumbers[instruction.firstParamIndex] *= this->signedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_MUL_UNSIGNED_NUMBER:
        this->unsignedNumbers[instruction.firstParamIndex] *= this->unsignedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_DIV_SIGNED_NUMBER:
        if (this->signedNumbers[instruction.secondParamIndex] == 0)
            throw ExecutionException("Division by zero (signed number)", currentProgramCounter);
        this->signedNumbers[instruction.firstParamIndex] /= this->signedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_DIV_UNSIGNED_NUMBER:
        if (this->unsignedNumbers[instruction.secondParamIndex] == 0)
            throw ExecutionException("Division by zero (unsigned number)", currentProgramCounter);
        this->unsignedNumbers[instruction.firstParamIndex] /= this->unsignedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_MOD_SIGNED_NUMBER:
        if (this->signedNumbers[instruction.secondParamIndex] == 0)
            throw ExecutionException("Modulo by zero (signed number)", currentProgramCounter);
        this->signedNumbers[instruction.firstParamIndex] %= this->signedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case VALUE_MOD_UNSIGNED_NUMBER:
        if (this->unsignedNumbers[instruction.secondParamIndex] == 0)
            throw ExecutionException("Modulo by zero (unsigned number)", currentProgramCounter);
        this->unsignedNumbers[instruction.firstParamIndex] %= this->unsignedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;


    /* Basic Filters */
    case FILTER_VALUE_EQUAL_SIGNED_NUMBER:
        if (this->signedNumbers[instruction.firstParamIndex] == this->signedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_SIGNED_NUMBER:
        if (this->signedNumbers[instruction.firstParamIndex] != this->signedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_SIGNED_NUMBER:
        if (this->signedNumbers[instruction.firstParamIndex] < this->signedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_SIGNED_NUMBER:
        if (this->signedNumbers[instruction.firstParamIndex] <= this->signedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_SIGNED_NUMBER:
        if (this->signedNumbers[instruction.firstParamIndex] > this->signedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_SIGNED_NUMBER:
        if (this->signedNumbers[instruction.firstParamIndex] >= this->signedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_VALUE_EQUAL_UNSIGNED_NUMBER:
        if (this->unsignedNumbers[instruction.firstParamIndex] == this->unsignedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_UNSIGNED_NUMBER:
        if (this->unsignedNumbers[instruction.firstParamIndex] != this->unsignedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_UNSIGNED_NUMBER:
        if (this->unsignedNumbers[instruction.firstParamIndex] < this->unsignedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_UNSIGNED_NUMBER:
        if (this->unsignedNumbers[instruction.firstParamIndex] <= this->unsignedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_UNSIGNED_NUMBER:
        if (this->unsignedNumbers[instruction.firstParamIndex] > this->unsignedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_UNSIGNED_NUMBER:
        if (this->unsignedNumbers[instruction.firstParamIndex] >= this->unsignedNumbers[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_VALUE_EQUAL_GUID:
        if (this->guids[instruction.firstParamIndex] == this->guids[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_GUID:
        if (this->guids[instruction.firstParamIndex] != this->guids[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_VALUE_EQUAL_STRING8:
        if (this->strings8[instruction.firstParamIndex] == this->strings8[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_CONTAINED_STRING8:
        if (this->strings8[instruction.firstParamIndex].find(this->strings8[instruction.secondParamIndex]) != NPOS)
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_STRING8:
        if (this->strings8[instruction.firstParamIndex] != this->strings8[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_CONTAINED_STRING8:
        if (this->strings8[instruction.firstParamIndex].find(this->strings8[instruction.secondParamIndex]) == NPOS)
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_VALUE_EQUAL_STRING16:
        if (this->strings16[instruction.firstParamIndex] == this->strings16[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_CONTAINED_STRING16:
        if (this->strings16[instruction.firstParamIndex].find(this->strings16[instruction.secondParamIndex]) != NPOS)
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_STRING16:
        if (this->strings16[instruction.firstParamIndex] != this->strings16[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_CONTAINED_STRING16:
        if (this->strings16[instruction.firstParamIndex].find(this->strings16[instruction.secondParamIndex]) == NPOS)
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_VALUE_MATCH_ALL_FLAGS:
        if ((this->flagFields[instruction.firstParamIndex] & this->flagFields[instruction.secondParamIndex]) == this->flagFields[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_MATCH_ANY_FLAGS:
        if ((this->flagFields[instruction.firstParamIndex] & this->flagFields[instruction.secondParamIndex]) > 0)
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_MATCH_ALL_FLAGS:
        if ((this->flagFields[instruction.firstParamIndex] & this->flagFields[instruction.secondParamIndex]) != this->flagFields[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_MATCH_ANY_FLAGS:
        if ((this->flagFields[instruction.firstParamIndex] & this->flagFields[instruction.secondParamIndex]) == 0)
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_SET_CONTAINED_SIGNED_NUMBER:
        if (contains(this->signedNumbersSets[instruction.firstParamIndex], this->signedNumbers[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_SIGNED_NUMBER:
        if (!contains(this->signedNumbersSets[instruction.firstParamIndex], this->signedNumbers[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_EQUAL_SIGNED_NUMBER:
        if (this->signedNumbersSets[instruction.firstParamIndex] == this->signedNumbersSets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_EQUAL_SIGNED_NUMBER:
        if (this->signedNumbersSets[instruction.firstParamIndex] != this->signedNumbersSets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_SUBSET_SIGNED_NUMBER:
        if (isSubset(this->signedNumbersSets[instruction.firstParamIndex], this->signedNumbersSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_SUBSET_SIGNED_NUMBER:
        if (!isSubset(this->signedNumbersSets[instruction.firstParamIndex], this->signedNumbersSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_DISJOINT_SIGNED_NUMBER:
        if (!intersects(this->signedNumbersSets[instruction.firstParamIndex], this->signedNumbersSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_DISJOINT_SIGNED_NUMBER:
        if (intersects(this->signedNumbersSets[instruction.firstParamIndex], this->signedNumbersSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_SET_CONTAINED_UNSIGNED_NUMBER:
        if (contains(this->unsignedNumbersSets[instruction.firstParamIndex], this->unsignedNumbers[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_UNSIGNED_NUMBER:
        if (!contains(this->unsignedNumbersSets[instruction.firstParamIndex], this->unsignedNumbers[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_EQUAL_UNSIGNED_NUMBER:
        if (this->unsignedNumbersSets[instruction.firstParamIndex] == this->unsignedNumbersSets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_EQUAL_UNSIGNED_NUMBER:
        if (this->unsignedNumbersSets[instruction.firstParamIndex] != this->unsignedNumbersSets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_SUBSET_UNSIGNED_NUMBER:
        if (isSubset(this->unsignedNumbersSets[instruction.firstParamIndex], this->unsignedNumbersSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_SUBSET_UNSIGNED_NUMBER:
        if (!isSubset(this->unsignedNumbersSets[instruction.firstParamIndex], this->unsignedNumbersSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_DISJOINT_UNSIGNED_NUMBER:
        if (!intersects(this->unsignedNumbersSets[instruction.firstParamIndex], this->unsignedNumbersSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_DISJOINT_UNSIGNED_NUMBER:
        if (intersects(this->unsignedNumbersSets[instruction.firstParamIndex], this->unsignedNumbersSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_SET_CONTAINED_GUID:
        if (contains(this->guidsSets[instruction.firstParamIndex], this->guids[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_GUID:
        if (!contains(this->guidsSets[instruction.firstParamIndex], this->guids[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_EQUAL_GUID:
        if (this->guidsSets[instruction.firstParamIndex] == this->guidsSets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_EQUAL_GUID:
        if (this->guidsSets[instruction.firstParamIndex] != this->guidsSets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_SUBSET_GUID:
        if (isSubset(this->guidsSets[instruction.firstParamIndex], this->guidsSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_SUBSET_GUID:
        if (!isSubset(this->guidsSets[instruction.firstParamIndex], this->guidsSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_DISJOINT_GUID:
        if (!intersects(this->guidsSets[instruction.firstParamIndex], this->guidsSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_DISJOINT_GUID:
        if (intersects(this->guidsSets[instruction.firstParamIndex], this->guidsSets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_SET_CONTAINED_EQUAL_STRING8:
        if (contains(this->strings8Sets[instruction.firstParamIndex], this->strings8[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_CONTAINED_SUBSTRING_STRING8:
        if (containsSubstr8(this->strings8Sets[instruction.firstParamIndex], this->strings8[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_EQUAL_STRING8:
        if (!contains(this->strings8Sets[instruction.firstParamIndex], this->strings8[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_SUBSTRING_STRING8:
        if (!containsSubstr8(this->strings8Sets[instruction.firstParamIndex], this->strings8[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_ANY_IN_STRING8:
        if (anyInStr8(this->strings8Sets[instruction.firstParamIndex], this->strings8[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_ALL_IN_STRING8:
        if (allInStr8(this->strings8Sets[instruction.firstParamIndex], this->strings8[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_ANY_IN_STRING8:
        if (!anyInStr8(this->strings8Sets[instruction.firstParamIndex], this->strings8[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_ALL_IN_STRING8:
        if (!allInStr8(this->strings8Sets[instruction.firstParamIndex], this->strings8[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_EQUAL_STRING8:
        if (this->strings8Sets[instruction.firstParamIndex] == this->strings8Sets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_EQUAL_STRING8:
        if (this->strings8Sets[instruction.firstParamIndex] != this->strings8Sets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_SUBSET_STRING8:
        if (isSubset(this->strings8Sets[instruction.firstParamIndex], this->strings8Sets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_SUBSET_STRING8:
        if (!isSubset(this->strings8Sets[instruction.firstParamIndex], this->strings8Sets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_DISJOINT_STRING8:
        if (!intersects(this->strings8Sets[instruction.firstParamIndex], this->strings8Sets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_DISJOINT_STRING8:
        if (intersects(this->strings8Sets[instruction.firstParamIndex], this->strings8Sets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;

    case FILTER_SET_CONTAINED_EQUAL_STRING16:
        if (contains(this->strings16Sets[instruction.firstParamIndex], this->strings16[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_CONTAINED_SUBSTRING_STRING16:
        if (containsSubstr16(this->strings16Sets[instruction.firstParamIndex], this->strings16[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_EQUAL_STRING16:
        if (!contains(this->strings16Sets[instruction.firstParamIndex], this->strings16[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_SUBSTRING_STRING16:
        if (!containsSubstr16(this->strings16Sets[instruction.firstParamIndex], this->strings16[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_ANY_IN_STRING16:
        if (anyInStr16(this->strings16Sets[instruction.firstParamIndex], this->strings16[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_ALL_IN_STRING16:
        if (allInStr16(this->strings16Sets[instruction.firstParamIndex], this->strings16[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_ANY_IN_STRING16:
        if (!anyInStr16(this->strings16Sets[instruction.firstParamIndex], this->strings16[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_ALL_IN_STRING16:
        if (!allInStr16(this->strings16Sets[instruction.firstParamIndex], this->strings16[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_EQUAL_STRING16:
        if (this->strings16Sets[instruction.firstParamIndex] == this->strings16Sets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_EQUAL_STRING16:
        if (this->strings16Sets[instruction.firstParamIndex] != this->strings16Sets[instruction.secondParamIndex])
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_SUBSET_STRING16:
        if (isSubset(this->strings16Sets[instruction.firstParamIndex], this->strings16Sets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_SUBSET_STRING16:
        if (!isSubset(this->strings16Sets[instruction.firstParamIndex], this->strings16Sets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_DISJOINT_STRING16:
        if (!intersects(this->strings16Sets[instruction.firstParamIndex], this->strings16Sets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_DISJOINT_STRING16:
        if (intersects(this->strings16Sets[instruction.firstParamIndex], this->strings16Sets[instruction.secondParamIndex]))
        {
            return currentProgramCounter + 2;
        }
        return currentProgramCounter + 1;
        break;


    /* Basic Conversion */
    case CONVERT_VALUE_SIGNED_TO_UNSIGNED_NUMBER:
        this->unsignedNumbers[instruction.firstParamIndex] = (UINT64) this->signedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case CONVERT_SET_SIGNED_TO_UNSIGNED_NUMBER:
        for (SINT64 number: this->signedNumbersSets[instruction.secondParamIndex])
        {
            this->unsignedNumbersSets[instruction.firstParamIndex].insert((UINT64) number);
        }
        return currentProgramCounter + 1;
        break;
    case CONVERT_VALUE_UNSIGNED_TO_SIGNED_NUMBER:
        this->signedNumbers[instruction.firstParamIndex] = (SINT64) this->unsignedNumbers[instruction.secondParamIndex];
        return currentProgramCounter + 1;
        break;
    case CONVERT_SET_UNSIGNED_TO_SIGNED_NUMBER:
        for (UINT64 number: this->unsignedNumbersSets[instruction.secondParamIndex])
        {
            this->signedNumbersSets[instruction.firstParamIndex].insert((SINT64) number);
        }
        return currentProgramCounter + 1;
        break;

    case CONVERT_VALUE_GUID_TO_STRING8:
        this->strings8[instruction.firstParamIndex] = this->guids[instruction.secondParamIndex].toCppStr8();
        return currentProgramCounter + 1;
        break;
    case CONVERT_SET_GUID_TO_STRING8:
        for (const GUID& guid : this->guidsSets[instruction.secondParamIndex])
        {
            this->strings8Sets[instruction.firstParamIndex].insert(guid.toCppStr8());
        }
        return currentProgramCounter + 1;
        break;
    case CONVERT_VALUE_GUID_TO_STRING16:
        this->strings16[instruction.firstParamIndex] = this->guids[instruction.secondParamIndex].toCppStr16();
        return currentProgramCounter + 1;
        break;
    case CONVERT_SET_GUID_TO_STRING16:
        for (const GUID& guid : this->guidsSets[instruction.secondParamIndex])
        {
            this->strings16Sets[instruction.firstParamIndex].insert(guid.toCppStr16());
        }
        return currentProgramCounter + 1;
        break;

    case CONVERT_VALUE_STRING8_TO_STRING16:
        this->strings16[instruction.firstParamIndex] = CONV_CPPSTR8_TO_CPPSTR16(this->strings8[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case CONVERT_SET_STRING8_TO_STRING16:
        for (const CppStr8& str : this->strings8Sets[instruction.secondParamIndex])
        {
            this->strings16Sets[instruction.firstParamIndex].insert(CONV_CPPSTR8_TO_CPPSTR16(str));
        }
        return currentProgramCounter + 1;
        break;
    case CONVERT_VALUE_STRING16_TO_STRING8:
        this->strings8[instruction.firstParamIndex] = CONV_CPPSTR16_TO_CPPSTR8(this->strings16[instruction.secondParamIndex]);
        return currentProgramCounter + 1;
        break;
    case CONVERT_SET_STRING16_TO_STRING8:
        for (const CppStr16& str : this->strings16Sets[instruction.secondParamIndex])
        {
            this->strings8Sets[instruction.firstParamIndex].insert(CONV_CPPSTR16_TO_CPPSTR8(str));
        }
        return currentProgramCounter + 1;
        break;


    /* Header */
    case VALUE_PRINT_CAPTURED_EVENT_COUNT:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getCapturedEventCount(), "header.CapturedCount");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_CAPTURED_EVENT_COUNT:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getCapturedEventCount();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_CAPTURED_EVENT_COUNT:
        this->event.setCapturedEventCount(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_CAPTURED_EVENT_COUNT:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getCapturedEventCount());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_CAPTURED_EVENT_COUNT:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getCapturedEventCount());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_CAPTURED_EVENT_COUNT:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getCapturedEventCount()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_CAPTURED_EVENT_COUNT:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getCapturedEventCount()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_CAPTURED_EVENT_COUNT:
        if (this->event.getCapturedEventCount() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_CAPTURED_EVENT_COUNT:
        if (this->event.getCapturedEventCount() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_CAPTURED_EVENT_COUNT:
        if (this->event.getCapturedEventCount() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_CAPTURED_EVENT_COUNT:
        if (this->event.getCapturedEventCount() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_CAPTURED_EVENT_COUNT:
        if (this->event.getCapturedEventCount() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_CAPTURED_EVENT_COUNT:
        if (this->event.getCapturedEventCount() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case VALUE_PRINT_WRITTEN_EVENT_COUNT:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getWrittenEventCount(), "header.WrittenCount");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_WRITTEN_EVENT_COUNT:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getWrittenEventCount();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_WRITTEN_EVENT_COUNT:
        this->event.setWrittenEventCount(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_WRITTEN_EVENT_COUNT:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getWrittenEventCount());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_WRITTEN_EVENT_COUNT:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getWrittenEventCount());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_WRITTEN_EVENT_COUNT:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getWrittenEventCount()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_WRITTEN_EVENT_COUNT:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getWrittenEventCount()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_WRITTEN_EVENT_COUNT:
        if (this->event.getWrittenEventCount() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_WRITTEN_EVENT_COUNT:
        if (this->event.getWrittenEventCount() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_WRITTEN_EVENT_COUNT:
        if (this->event.getWrittenEventCount() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_WRITTEN_EVENT_COUNT:
        if (this->event.getWrittenEventCount() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_WRITTEN_EVENT_COUNT:
        if (this->event.getWrittenEventCount() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_WRITTEN_EVENT_COUNT:
        if (this->event.getWrittenEventCount() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case VALUE_PRINT_TIMESTAMP:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getTimestamp(), "header.Timestamp");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_TIMESTAMP:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getTimestamp();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_TIMESTAMP:
        this->event.setTimestamp(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_TIMESTAMP:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getTimestamp());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_TIMESTAMP:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getTimestamp());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_TIMESTAMP:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getTimestamp()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_TIMESTAMP:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getTimestamp()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_TIMESTAMP:
        if (this->event.getTimestamp() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_TIMESTAMP:
        if (this->event.getTimestamp() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_TIMESTAMP:
        if (this->event.getTimestamp() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_TIMESTAMP:
        if (this->event.getTimestamp() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_TIMESTAMP:
        if (this->event.getTimestamp() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_TIMESTAMP:
        if (this->event.getTimestamp() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case VALUE_PRINT_EXTRACTION_METHOD:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printExtractionMethod(this->event.getExtractionMethod(), "header.ExtractionMethod");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_EXTRACTION_METHOD:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getExtractionMethod();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_EXTRACTION_METHOD:
        this->event.setExtractionMethod((ExtractionMethod) this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_EXTRACTION_METHOD:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getExtractionMethod());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_EXTRACTION_METHOD:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getExtractionMethod());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_EXTRACTION_METHOD:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getExtractionMethod()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_EXTRACTION_METHOD:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getExtractionMethod()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_EXTRACTION_METHOD:
        if (this->event.getExtractionMethod() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_EXTRACTION_METHOD:
        if (this->event.getExtractionMethod() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EXTRACTION_METHOD:
        if (this->event.getExtractionMethod() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_EXTRACTION_METHOD:
        if (this->event.getExtractionMethod() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EXTRACTION_METHOD:
        if (this->event.getExtractionMethod() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_EXTRACTION_METHOD:
        if (this->event.getExtractionMethod() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;


    /* Context */
    case DETERMINE_CPU_ID:
        this->determineCpuID();
        return currentProgramCounter + 1;
        break;
    case DETERMINE_CPU_ID_DRAK:
        this->determineCpuIDViaDrak();
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_CPU_ID:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getCpuID(), "context.CpuID");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_CPU_ID:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getCpuID();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_CPU_ID:
        this->event.setCpuID(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_CPU_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getCpuID());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_CPU_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getCpuID());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_CPU_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getCpuID()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_CPU_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getCpuID()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_CPU_ID:
        if (this->event.getCpuID() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_CPU_ID:
        if (this->event.getCpuID() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_CPU_ID:
        if (this->event.getCpuID() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_CPU_ID:
        if (this->event.getCpuID() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_CPU_ID:
        if (this->event.getCpuID() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_CPU_ID:
        if (this->event.getCpuID() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_IRQL:
        this->determineIRQL();
        return currentProgramCounter + 1;
        break;
    case DETERMINE_IRQL_DRAK:
        this->determineIRQLViaDrak();
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_IRQL:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getIrql(), "context.IRQL");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_IRQL:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getIrql();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_IRQL:
        this->event.setIrql(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_IRQL:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getIrql());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_IRQL:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getIrql());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_IRQL:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getIrql()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_IRQL:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getIrql()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_IRQL:
        if (this->event.getIrql() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_IRQL:
        if (this->event.getIrql() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_IRQL:
        if (this->event.getIrql() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_IRQL:
        if (this->event.getIrql() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_IRQL:
        if (this->event.getIrql() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_IRQL:
        if (this->event.getIrql() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_THREAD_ID:
        this->determineThreadID();
        return currentProgramCounter + 1;
        break;
    case DETERMINE_THREAD_ID_DRAK:
        this->determineThreadIDViaDrak();
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_THREAD_ID:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getThreadID(), "context.TID");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_THREAD_ID:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getThreadID();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_THREAD_ID:
        this->event.setThreadID(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_THREAD_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getThreadID());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_THREAD_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getThreadID());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_THREAD_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getThreadID()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_THREAD_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getThreadID()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_THREAD_ID:
        if (this->event.getThreadID() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_THREAD_ID:
        if (this->event.getThreadID() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_THREAD_ID:
        if (this->event.getThreadID() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_THREAD_ID:
        if (this->event.getThreadID() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_THREAD_ID:
        if (this->event.getThreadID() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_THREAD_ID:
        if (this->event.getThreadID() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_PROCESS_ID:
        this->determineProcessID();
        return currentProgramCounter + 1;
        break;
    case DETERMINE_PROCESS_ID_DRAK:
        this->determineProcessIDViaDrak();
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_PROCESS_ID:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getProcessID(), "context.PID");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_PROCESS_ID:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getProcessID();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_PROCESS_ID:
        this->event.setProcessID(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_PROCESS_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getProcessID());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_PROCESS_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getProcessID());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_PROCESS_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getProcessID()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_PROCESS_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getProcessID()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_PROCESS_ID:
        if (this->event.getProcessID() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_PROCESS_ID:
        if (this->event.getProcessID() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_PROCESS_ID:
        if (this->event.getProcessID() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_PROCESS_ID:
        if (this->event.getProcessID() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_PROCESS_ID:
        if (this->event.getProcessID() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_PROCESS_ID:
        if (this->event.getProcessID() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_PARENT_PROCESS_ID:
        this->determineParentProcessID();
        return currentProgramCounter + 1;
        break;
    case DETERMINE_PARENT_PROCESS_ID_DRAK:
        this->determineParentProcessIDViaDrak();
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_PARENT_PROCESS_ID:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getParentProcessID(), "context.PPID");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_PARENT_PROCESS_ID:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getParentProcessID();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_PARENT_PROCESS_ID:
        this->event.setParentProcessID(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_PARENT_PROCESS_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getParentProcessID());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_PARENT_PROCESS_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getParentProcessID());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_PARENT_PROCESS_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getParentProcessID()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_PARENT_PROCESS_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getParentProcessID()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_PARENT_PROCESS_ID:
        if (this->event.getParentProcessID() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_PARENT_PROCESS_ID:
        if (this->event.getParentProcessID() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_PARENT_PROCESS_ID:
        if (this->event.getParentProcessID() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_PARENT_PROCESS_ID:
        if (this->event.getParentProcessID() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_PARENT_PROCESS_ID:
        if (this->event.getParentProcessID() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_PARENT_PROCESS_ID:
        if (this->event.getParentProcessID() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_PROCESS_NAME:
        this->determineProcessName();
        return currentProgramCounter + 1;
        break;
    case DETERMINE_PROCESS_NAME_DRAK:
        this->determineProcessNameViaDrak();
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_PROCESS_NAME:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printString8(this->event.getProcessName(), "context.ProcessName");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_PROCESS_NAME:
        this->strings8[instruction.firstParamIndex] = this->event.getProcessName();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_PROCESS_NAME:
        this->event.setProcessName(this->strings8[instruction.firstParamIndex].c_str());
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_PROCESS_NAME:
        this->strings8Sets[instruction.firstParamIndex].insert(this->event.getProcessName());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_PROCESS_NAME:
        this->strings8Sets[instruction.firstParamIndex].erase(this->event.getProcessName());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_EQUAL_PROCESS_NAME:
        if (this->strings8Sets[instruction.firstParamIndex].find(this->event.getProcessName()) != this->strings8Sets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_SUBSTRING_PROCESS_NAME:
        if (this->strings8Sets[instruction.firstParamIndex].find(this->event.getProcessName()) == this->strings8Sets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_EQUAL_PROCESS_NAME:
        for (const CppStr8& str : this->strings8Sets[instruction.firstParamIndex])
        {
            if (this->event.getProcessName().find(str) > 0)
            {
                return instruction.secondParamIndex;
            }
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_SUBSTRING_PROCESS_NAME:
        for (const CppStr8& str : this->strings8Sets[instruction.firstParamIndex])
        {
            if (this->event.getProcessName().find(str) > 0)
            {
                return currentProgramCounter + 1;
            }
        }
        return instruction.secondParamIndex;
        break;
    case FILTER_SET_CONTAINED_ANY_PROCESS_NAME:
        if (anyInStr8(this->strings8Sets[instruction.firstParamIndex], this->event.getProcessName()))
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_CONTAINED_ALL_PROCESS_NAME:
        if (allInStr8(this->strings8Sets[instruction.firstParamIndex], this->event.getProcessName()))
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_ANY_PROCESS_NAME:
        if (!anyInStr8(this->strings8Sets[instruction.firstParamIndex], this->event.getProcessName()))
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_ALL_PROCESS_NAME:
        if (!allInStr8(this->strings8Sets[instruction.firstParamIndex], this->event.getProcessName()))
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_PROCESS_NAME:
        if (this->event.getProcessName() == this->strings8[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_CONTAINED_PROCESS_NAME:
        if (this->event.getProcessName().find(this->strings8[instruction.firstParamIndex]) > 0)
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_PROCESS_NAME:
        if (this->event.getProcessName() != this->strings8[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_CONTAINED_PROCESS_NAME:
        if (this->event.getProcessName().find(this->strings8[instruction.firstParamIndex]) == 0)
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_IMAGE_PATH_NAME:
        this->determineImagePathName();
        return currentProgramCounter + 1;
        break;
    case DETERMINE_IMAGE_PATH_NAME_DRAK:
        this->determineImagePathNameViaDrak();
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_IMAGE_PATH_NAME:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printString16(this->event.getImagePathName(), "context.ExePathName");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_IMAGE_PATH_NAME:
        this->strings16[instruction.firstParamIndex] = this->event.getImagePathName();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_IMAGE_PATH_NAME:
        this->event.setImagePathName(this->strings16[instruction.firstParamIndex].c_str());
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_IMAGE_PATH_NAME:
        this->strings16Sets[instruction.firstParamIndex].insert(this->event.getImagePathName());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_IMAGE_PATH_NAME:
        this->strings16Sets[instruction.firstParamIndex].erase(this->event.getImagePathName());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_EQUAL_IMAGE_PATH_NAME:
        if (this->strings16Sets[instruction.firstParamIndex].find(this->event.getImagePathName()) == this->strings16Sets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_SUBSTRING_IMAGE_PATH_NAME:
        if (this->strings16Sets[instruction.firstParamIndex].find(this->event.getImagePathName()) == this->strings16Sets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_EQUAL_IMAGE_PATH_NAME:
        for (const CppStr16& str : this->strings16Sets[instruction.firstParamIndex])
        {
            if (this->event.getImagePathName().find(str) > 0)
            {
                return instruction.secondParamIndex;
            }
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_SUBSTRING_IMAGE_PATH_NAME:
        for (const CppStr16& str : this->strings16Sets[instruction.firstParamIndex])
        {
            if (this->event.getImagePathName().find(str) > 0)
            {
                return currentProgramCounter + 1;
            }
        }
        return instruction.secondParamIndex;
        break;
    case FILTER_SET_CONTAINED_ANY_IMAGE_PATH_NAME:
        if (anyInStr16(this->strings16Sets[instruction.firstParamIndex], this->event.getImagePathName()))
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_CONTAINED_ALL_IMAGE_PATH_NAME:
        if (allInStr16(this->strings16Sets[instruction.firstParamIndex], this->event.getImagePathName()))
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_ANY_IMAGE_PATH_NAME:
        if (!anyInStr16(this->strings16Sets[instruction.firstParamIndex], this->event.getImagePathName()))
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_CONTAINED_ALL_IMAGE_PATH_NAME:
        if (!allInStr16(this->strings16Sets[instruction.firstParamIndex], this->event.getImagePathName()))
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_IMAGE_PATH_NAME:
        if (this->event.getImagePathName() == this->strings16[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_CONTAINED_IMAGE_PATH_NAME:
        if (this->event.getImagePathName().find(this->strings16[instruction.firstParamIndex]) > 0)
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_IMAGE_PATH_NAME:
        if (this->event.getImagePathName() != this->strings16[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_CONTAINED_IMAGE_PATH_NAME:
        if (this->event.getImagePathName().find(this->strings16[instruction.firstParamIndex]) == 0)
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;


    /* Provider Class */
    case DETERMINE_PROVIDER_CLASS_GUID:
        this->determineProviderClassGUID() THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_PROVIDER_CLASS_GUID:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printGUID(this->event.getProviderClassGUID(), "event.ProviderClass");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_PROVIDER_CLASS_GUID:
        this->guids[instruction.firstParamIndex] = this->event.getProviderClassGUID();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_PROVIDER_CLASS_GUID:
        this->event.setProviderClassGUID(this->guids[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_PROVIDER_CLASS_GUID:
        this->guidsSets[instruction.firstParamIndex].insert(this->event.getProviderClassGUID());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_PROVIDER_CLASS_GUID:
        this->guidsSets[instruction.firstParamIndex].erase(this->event.getProviderClassGUID());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_PROVIDER_CLASS_GUID:
        if (this->guidsSets[instruction.firstParamIndex].find(this->event.getProviderClassGUID()) != this->guidsSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_PROVIDER_CLASS_GUID:
        if (this->guidsSets[instruction.firstParamIndex].find(this->event.getProviderClassGUID()) == this->guidsSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_PROVIDER_CLASS_GUID:
        if (this->event.getProviderClassGUID() == this->guids[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_PROVIDER_CLASS_GUID:
        if (this->event.getProviderClassGUID() != this->guids[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;


    /* Event Descriptor */
    case DETERMINE_EVENT_ID:
        this->determineEventID() THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_EVENT_ID:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getEventID(), "event.ID");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_EVENT_ID:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getEventID();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_EVENT_ID:
        this->event.setEventID(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_EVENT_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getEventID());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_EVENT_ID:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getEventID());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_EVENT_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventID()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_EVENT_ID:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventID()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_EVENT_ID:
        if (this->event.getEventID() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_EVENT_ID:
        if (this->event.getEventID() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EVENT_ID:
        if (this->event.getEventID() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_EVENT_ID:
        if (this->event.getEventID() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EVENT_ID:
        if (this->event.getEventID() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_EVENT_ID:
        if (this->event.getEventID() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_EVENT_VERSION:
        this->determineEventVersion() THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_EVENT_VERSION:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getEventVersion(), "event.Version");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_EVENT_VERSION:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getEventVersion();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_EVENT_VERSION:
        this->event.setEventVersion(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_EVENT_VERSION:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getEventVersion());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_EVENT_VERSION:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getEventVersion());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_EVENT_VERSION:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventVersion()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_EVENT_VERSION:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventVersion()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_EVENT_VERSION:
        if (this->event.getEventVersion() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_EVENT_VERSION:
        if (this->event.getEventVersion() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EVENT_VERSION:
        if (this->event.getEventVersion() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_EVENT_VERSION:
        if (this->event.getEventVersion() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EVENT_VERSION:
        if (this->event.getEventVersion() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_EVENT_VERSION:
        if (this->event.getEventVersion() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_EVENT_CHANNEL:
        this->determineEventChannel() THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_EVENT_CHANNEL:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getEventChannel(), "event.Channel");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_EVENT_CHANNEL:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getEventChannel();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_EVENT_CHANNEL:
        this->event.setEventChannel(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_EVENT_CHANNEL:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getEventChannel());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_EVENT_CHANNEL:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getEventChannel());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_EVENT_CHANNEL:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventChannel()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_EVENT_CHANNEL:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventChannel()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_EVENT_CHANNEL:
        if (this->event.getEventChannel() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_EVENT_CHANNEL:
        if (this->event.getEventChannel() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EVENT_CHANNEL:
        if (this->event.getEventChannel() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_EVENT_CHANNEL:
        if (this->event.getEventChannel() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EVENT_CHANNEL:
        if (this->event.getEventChannel() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_EVENT_CHANNEL:
        if (this->event.getEventChannel() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_EVENT_LEVEL:
        this->determineEventLevel() THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_EVENT_LEVEL:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printLevel(this->event.getEventLevel(), "event.Level");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_EVENT_LEVEL:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getEventLevel();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_EVENT_LEVEL:
        this->event.setEventLevel(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_EVENT_LEVEL:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getEventLevel());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_EVENT_LEVEL:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getEventLevel());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_EVENT_LEVEL:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventLevel()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_EVENT_LEVEL:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventLevel()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_EVENT_LEVEL:
        if (this->event.getEventLevel() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_EVENT_LEVEL:
        if (this->event.getEventLevel() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EVENT_LEVEL:
        if (this->event.getEventLevel() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_EVENT_LEVEL:
        if (this->event.getEventLevel() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EVENT_LEVEL:
        if (this->event.getEventLevel() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_EVENT_LEVEL:
        if (this->event.getEventLevel() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_EVENT_OPCODE:
        this->determineEventOpcode() THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_EVENT_OPCODE:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getEventOpcode(), "event.Opcode");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_EVENT_OPCODE:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getEventOpcode();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_EVENT_OPCODE:
        this->event.setEventOpcode(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_EVENT_OPCODE:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getEventOpcode());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_EVENT_OPCODE:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getEventOpcode());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_EVENT_OPCODE:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventOpcode()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_EVENT_OPCODE:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventOpcode()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_EVENT_OPCODE:
        if (this->event.getEventOpcode() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_EVENT_OPCODE:
        if (this->event.getEventOpcode() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EVENT_OPCODE:
        if (this->event.getEventOpcode() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_EVENT_OPCODE:
        if (this->event.getEventOpcode() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EVENT_OPCODE:
        if (this->event.getEventOpcode() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_EVENT_OPCODE:
        if (this->event.getEventOpcode() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_EVENT_TASK:
        this->determineEventTask() THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_EVENT_TASK:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printUnsignedNumber(this->event.getEventTask(), "event.Task");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_EVENT_TASK:
        this->unsignedNumbers[instruction.firstParamIndex] = this->event.getEventTask();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_EVENT_TASK:
        this->event.setEventTask(this->unsignedNumbers[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case SET_INSERT_EVENT_TASK:
        this->unsignedNumbersSets[instruction.firstParamIndex].insert(this->event.getEventTask());
        return currentProgramCounter + 1;
        break;
    case SET_REMOVE_EVENT_TASK:
        this->unsignedNumbersSets[instruction.firstParamIndex].erase(this->event.getEventTask());
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_IN_EVENT_TASK:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventTask()) != this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_SET_NOT_IN_EVENT_TASK:
        if (this->unsignedNumbersSets[instruction.firstParamIndex].find(this->event.getEventTask()) == this->unsignedNumbersSets[instruction.firstParamIndex].end())
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_EQUAL_EVENT_TASK:
        if (this->event.getEventTask() == this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_EQUAL_EVENT_TASK:
        if (this->event.getEventTask() != this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EVENT_TASK:
        if (this->event.getEventTask() < this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_LESS_EQUAL_EVENT_TASK:
        if (this->event.getEventTask() <= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EVENT_TASK:
        if (this->event.getEventTask() > this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_GREATER_EQUAL_EVENT_TASK:
        if (this->event.getEventTask() >= this->unsignedNumbers[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;

    case DETERMINE_EVENT_KEYWORDS:
        this->determineEventKeywords() THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case VALUE_PRINT_EVENT_KEYWORDS:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printFlagField(this->event.getEventKeywords(), "event.Keywords");
        return currentProgramCounter + 1;
        break;
    case VALUE_ASSIGN_EVENT_KEYWORDS:
        this->flagFields[instruction.firstParamIndex] = this->event.getEventTask();
        return currentProgramCounter + 1;
        break;
    case VALUE_COMBINE_EVENT_KEYWORDS:
        this->flagFields[instruction.firstParamIndex] |= this->event.getEventTask();
        return currentProgramCounter + 1;
        break;
    case VALUE_ERASE_EVENT_KEYWORDS:
        this->flagFields[instruction.firstParamIndex] ^= this->flagFields[instruction.firstParamIndex] & this->event.getEventTask();
        return currentProgramCounter + 1;
        break;
    case VALUE_CHANGE_EVENT_KEYWORDS:
        this->event.setEventKeywords(this->flagFields[instruction.firstParamIndex]);
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_MATCH_ALL_EVENT_KEYWORDS:
        if ((this->flagFields[instruction.firstParamIndex] & this->event.getEventKeywords()) == this->flagFields[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_MATCH_ANY_EVENT_KEYWORDS:
        if ((this->flagFields[instruction.firstParamIndex] & this->event.getEventKeywords()) > 0)
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_MATCH_ALL_EVENT_KEYWORDS:
        if ((this->flagFields[instruction.firstParamIndex] & this->event.getEventKeywords()) != this->flagFields[instruction.firstParamIndex])
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;
    case FILTER_VALUE_NOT_MATCH_ANY_EVENT_KEYWORDS:
        if ((this->flagFields[instruction.firstParamIndex] & this->event.getEventKeywords()) == 0)
        {
            return instruction.secondParamIndex;
        }
        return currentProgramCounter + 1;
        break;


    /* Payload */
    case DETERMINE_PAYLOAD:
        this->determinePayload() THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;

    case EXTEND_PAYLOAD_SIGNED_NUMBER:
        {
            SINT64 signedNumber = this->signedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&signedNumber), sizeof(SINT64)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(SINT64)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_UNSIGNED_NUMBER:
        {
            UINT64 unsignedNumber = this->unsignedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&unsignedNumber), sizeof(UINT64)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(UINT64)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_GUID:
        {
            GUID guid = this->guids[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&guid), sizeof(GUID)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(GUID)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_STRING8:
        {
            CppStr8& str8 = this->strings8[instruction.firstParamIndex];
            this->eventPayloadPool.insertString8(str8.c_str(), str8.length()) THROWS(RunTimeException);
            this->event.extendPayload(str8.length()) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_STRING16:
        {
            CppStr16& str16 = this->strings16[instruction.firstParamIndex];
            this->eventPayloadPool.insertString16(str16.c_str(), str16.length()) THROWS(RunTimeException);
            this->event.extendPayload(str16.length()) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_FLAGS:
        {
            FLAG64 flagField = this->flagFields[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&flagField), sizeof(FLAG64)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(FLAG64)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;

    case EXTEND_PAYLOAD_INT8:
        {
            SINT8 signedNumber = (SINT8) this->signedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&signedNumber), sizeof(SINT8)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(SINT8)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_UINT8:
        {
            UINT8 unsignedNumber = (UINT8) this->unsignedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&unsignedNumber), sizeof(UINT8)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(UINT8)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_INT16:
        {
            SINT16 signedNumber = (SINT16) this->signedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&signedNumber), sizeof(SINT16)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(SINT16)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_UINT16:
        {
            UINT16 unsignedNumber = (UINT16) this->unsignedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&unsignedNumber), sizeof(UINT16)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(UINT16)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_INT32:
        {
            SINT32 signedNumber = (SINT32) this->signedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&signedNumber), sizeof(SINT32)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(SINT32)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_UINT32:
        {
            UINT32 unsignedNumber = (UINT32) this->unsignedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&unsignedNumber), sizeof(UINT32)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(UINT32)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_INT64:
        {
            SINT64 signedNumber = (SINT64) this->signedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&signedNumber), sizeof(SINT64)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(SINT64)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_UINT64:
        {
            UINT64 unsignedNumber = (UINT64) this->unsignedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&unsignedNumber), sizeof(UINT64)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(UINT64)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_FLOAT:
        {
            FLOAT32 floatingPointNumber = (FLOAT32) atof(this->strings8[instruction.firstParamIndex].c_str());
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&floatingPointNumber), sizeof(FLOAT32)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(FLOAT32)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_DOUBLE:
        {
            FLOAT64 floatingPointNumber = (FLOAT64) atof(this->strings8[instruction.firstParamIndex].c_str());
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&floatingPointNumber), sizeof(FLOAT64)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(FLOAT64)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_BOOLEAN:
        {
            BOOL32 boolean = (BOOL32) this->unsignedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&boolean), sizeof(BOOL32)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(BOOL32)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_ANSI_STRING:
        {
            CppStr8& str8 = this->strings8[instruction.firstParamIndex];
            this->eventPayloadPool.insertString8(str8.c_str(), str8.length()) THROWS(RunTimeException);
            this->event.extendPayload(str8.length()) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_UNICODE_STRING:
        {
            CppStr16& str16 = this->strings16[instruction.firstParamIndex];
            this->eventPayloadPool.insertString16(str16.c_str(), str16.length()) THROWS(RunTimeException);
            this->event.extendPayload(str16.length()) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_BINARY:
        {
            CppStr8& hexStr = this->strings8[instruction.firstParamIndex];
            SIZE8 bufferSize = (SIZE8) (hexStr.length() / 2);
            BYTE* buffer = this->eventPayloadPool.allocate(bufferSize) THROWS(RunTimeException);
            getBytesFromHexStr(buffer, bufferSize, hexStr.c_str(), hexStr.length()) THROWS(InvalidArgException);
            this->event.extendPayload(bufferSize) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_POINTER:
        {
            VirtAddr64 pointer = (VirtAddr64) this->unsignedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&pointer), sizeof(VirtAddr64)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(VirtAddr64)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_UUID:
        {
            GUID guid = this->guids[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&guid), sizeof(GUID)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(GUID)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_SID:
        {
            SID sid(this->strings8[instruction.firstParamIndex]);
            SIZE8 bufferSize = sid.getSize();
            BYTE* buffer = this->eventPayloadPool.allocate(bufferSize) THROWS(RunTimeException);
            sid.writeToBuffer(buffer, bufferSize);
            this->event.extendPayload(bufferSize) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_FILETIME:
        {
            TIME64 fileTime = (TIME64) this->unsignedNumbers[instruction.firstParamIndex];
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&fileTime), sizeof(TIME64)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(TIME64)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;
    case EXTEND_PAYLOAD_SYSTEMTIME:
        {
            SystemTime systemTime(this->strings8[instruction.firstParamIndex]);
            this->eventPayloadPool.insertData(reinterpret_cast<const BYTE*>(&systemTime), sizeof(SystemTime)) THROWS(RunTimeException);
            this->event.extendPayload(sizeof(SystemTime)) THROWS(EventFieldNotAvailableException);
        }
        return currentProgramCounter + 1;
        break;

    case EXTRACT_FROM_PAYLOAD_INT8:
        {
            SINT8 int8Val = this->event.extractInt8FromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->signedNumbers[instruction.firstParamIndex] = (SINT64) int8Val;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_UINT8:
        {
            UINT8 uint8Val = this->event.extractUInt8FromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->unsignedNumbers[instruction.firstParamIndex] = (UINT64) uint8Val;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_INT16:
        {
            SINT16 int16Val = this->event.extractInt16FromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->signedNumbers[instruction.firstParamIndex] = (SINT64) int16Val;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_UINT16:
        {
            UINT16 uint16Val = this->event.extractUInt16FromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->unsignedNumbers[instruction.firstParamIndex] = (UINT64) uint16Val;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_INT32:
        {
            SINT32 int32Val = this->event.extractInt32FromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->signedNumbers[instruction.firstParamIndex] = (SINT64) int32Val;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_UINT32:
        {
            UINT32 uint32Val = this->event.extractUInt32FromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->unsignedNumbers[instruction.firstParamIndex] = (UINT64) uint32Val;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_INT64:
        {
            SINT64 int64Val = this->event.extractInt64FromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->signedNumbers[instruction.firstParamIndex] = (SINT64) int64Val;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_UINT64:
        {
            UINT64 uint64Val = this->event.extractUInt64FromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->unsignedNumbers[instruction.firstParamIndex] = (UINT64) uint64Val;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_FLOAT:
        {
            FLOAT32 floatVal = this->event.extractFloatFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->strings8[instruction.firstParamIndex] = std::to_string(floatVal);
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_DOUBLE:
        {
            FLOAT64 doubleVal = this->event.extractDoubleFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->strings8[instruction.firstParamIndex] = std::to_string(doubleVal);
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_BOOLEAN:
        {
            BOOL booleanVal = this->event.extractBooleanFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->unsignedNumbers[instruction.firstParamIndex] = (UINT64) (booleanVal ? 1 : 0);
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_ANSI_STRING:
        {
            CppStr8 ansiStringVal = this->event.extractAnsiStringFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->strings8[instruction.firstParamIndex] = ansiStringVal;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_UNICODE_STRING:
        {
            CppStr16 unicodeStringVal = this->event.extractUnicodeStringFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->strings16[instruction.firstParamIndex] = unicodeStringVal;
        }
        return currentProgramCounter + 1;
        break;
    //case EXTRACT_FROM_PAYLOAD_BINARY:
    //    we can not do this, because we need three instruction parameters but we have only two
    //    return currentProgramCounter + 1;
    //    break;
    case EXTRACT_FROM_PAYLOAD_POINTER:
        {
            VirtAddr64 pointerVal = this->event.extractPointerFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->unsignedNumbers[instruction.firstParamIndex] = (UINT64) pointerVal;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_UUID:
        {
            GUID guidVal = this->event.extractGUIDFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->guids[instruction.firstParamIndex] = guidVal;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_SID:
        {
            SID sidVal = this->event.extractSIDFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->strings8[instruction.firstParamIndex] = sidVal.toString();
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_FILETIME:
        {
            TIME64 fileTimeVal = this->event.extractFILETIMEFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->unsignedNumbers[instruction.firstParamIndex] = (UINT64) fileTimeVal;
        }
        return currentProgramCounter + 1;
        break;
    case EXTRACT_FROM_PAYLOAD_SYSTEMTIME:
        {
            SystemTime systemTimeVal = this->event.extractSYSTEMTIMEFromPayload(this->unsignedNumbers[instruction.secondParamIndex]) THROWS(EventFieldNotAvailableException, OutOfRangeException);
            this->strings8[instruction.firstParamIndex] = systemTimeVal.toString();
        }
        return currentProgramCounter + 1;
        break;


    /* Determine */
    case DETERMINE_ALL:
        this->determineAll();
        return currentProgramCounter + 1;
        break;
    case DETERMINE_ALL_DRAK:
        this->determineAllViaDrak();
        return currentProgramCounter + 1;
        break;


    /* VMI Get */
    case VMI_GET_PROCESS_ID_BY_PID:
        this->unsignedNumbers[instruction.firstParamIndex] = this->vmiGetProcessIDByPID((UINT32) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_ID_BY_HANDLE:
        this->unsignedNumbers[instruction.firstParamIndex] = this->vmiGetProcessIDByHandle((UINT64) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_NAME_BY_PID:
        this->strings8[instruction.firstParamIndex] = this->vmiGetProcessNameByPID((UINT32) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_NAME_BY_HANDLE:
        this->strings8[instruction.firstParamIndex] = this->vmiGetProcessNameByHandle((UINT64) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_EXE_PATH_NAME_BY_PID:
        this->strings8[instruction.firstParamIndex] = this->vmiGetProcessExecutablePathNameByPID((UINT32) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_EXE_PATH_NAME_BY_HANDLE:
        this->strings8[instruction.firstParamIndex] = this->vmiGetProcessExecutablePathNameByHandle((UINT64) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_COMMAND_LINE_BY_PID:
        this->strings8[instruction.firstParamIndex] = this->vmiGetProcessCommandLineByPID((UINT32) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_COMMAND_LINE_BY_HANDLE:
        this->strings8[instruction.firstParamIndex] = this->vmiGetProcessCommandLineByHandle((UINT64) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_USER_ID_BY_PID:
        this->unsignedNumbers[instruction.firstParamIndex] = this->vmiGetProcessUserIDByPID((UINT32) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_USER_ID_BY_HANDLE:
        this->unsignedNumbers[instruction.firstParamIndex] = this->vmiGetProcessUserIDByHandle((UINT64) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_PPID_BY_PID:
        this->unsignedNumbers[instruction.firstParamIndex] = this->vmiGetProcessPPIDByPID((UINT32) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;
    case VMI_GET_PROCESS_PPID_BY_HANDLE:
        this->unsignedNumbers[instruction.firstParamIndex] = this->vmiGetProcessPPIDByHandle((UINT64) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;

    case VMI_GET_REGISTRY_KEY_PATH_NAME_BY_HANDLE:
        this->strings8[instruction.firstParamIndex] = this->vmiGetRegistryKeyPathNameByHandle((UINT64) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;

    case VMI_GET_FILE_PATH_NAME_BY_HANDLE:
        this->strings8[instruction.firstParamIndex] = this->vmiGetFilePathNameByHandle((UINT64) this->unsignedNumbers[instruction.secondParamIndex]) THROWS(VmiException);
        return currentProgramCounter + 1;
        break;


    /* External Plugin Call */
    case EXTERN_YARASCANNER_SCAN_PROC:
        {
            PluginCallHandlerParams_YaraScanner_ScanProcAddrSpace params;
            params.pid = this->unsignedNumbers[instruction.firstParamIndex];
            STATUS status = pluginCallManager.call<PluginCallHandlerParams_YaraScanner_ScanProcAddrSpace>(
                PLUGIN_ID__YARASCANNER,
                FUNCTION_ID__YARASCANNER__SCAN_PROC_ADDR_SPACE,
                &params
            ) THROWS(PluginCallException);
            if (status != STATUS_SUCCESSFUL)
            {
                LOG_ERROR_EXCEPTION(PluginCallException("Called external plugin function exited with an error.",
                                                        status,
                                                        PLUGIN_ID__YARASCANNER,
                                                        PLUGIN_NAME__YARASCANNER,
                                                        FUNCTION_ID__YARASCANNER__SCAN_PROC_ADDR_SPACE,
                                                        FUNCTION_NAME__YARASCANNER__SCAN_PROC_ADDR_SPACE));
            }
        }
        return currentProgramCounter + 1;
        break;
    case EXTERN_YARASCANNER_SCAN_PROC_AOE:
        {
            PluginCallHandlerParams_YaraScanner_ScanProcAddrSpace params;
            params.pid = this->unsignedNumbers[instruction.firstParamIndex];
            STATUS status = pluginCallManager.call<PluginCallHandlerParams_YaraScanner_ScanProcAddrSpace>(
                PLUGIN_ID__YARASCANNER,
                FUNCTION_ID__YARASCANNER__SCAN_PROC_ADDR_SPACE,
                &params
            ) THROWS(PluginCallException);
            if (status != STATUS_SUCCESSFUL)
            {
                throw PluginCallException("Called external plugin function exited with an error.",
                                          status,
                                          PLUGIN_ID__YARASCANNER,
                                          PLUGIN_NAME__YARASCANNER,
                                          FUNCTION_ID__YARASCANNER__SCAN_PROC_ADDR_SPACE,
                                          FUNCTION_NAME__YARASCANNER__SCAN_PROC_ADDR_SPACE);
            }
        }
        return currentProgramCounter + 1;
        break;
    case EXTERN_YARASCANNER_SCAN_ALL:
        {
            PluginCallHandlerParams_YaraScanner_ScanAllAddrSpaces params;
            STATUS status = pluginCallManager.call<PluginCallHandlerParams_YaraScanner_ScanAllAddrSpaces>(
                PLUGIN_ID__YARASCANNER,
                FUNCTION_ID__YARASCANNER__SCAN_ALL_ADDR_SPACES,
                &params
            ) THROWS(PluginCallException);
            if (status != STATUS_SUCCESSFUL)
            {
                LOG_ERROR_EXCEPTION(PluginCallException("Called external plugin function exited with an error.",
                                                        status,
                                                        PLUGIN_ID__YARASCANNER,
                                                        PLUGIN_NAME__YARASCANNER,
                                                        FUNCTION_ID__YARASCANNER__SCAN_PROC_ADDR_SPACE,
                                                        FUNCTION_NAME__YARASCANNER__SCAN_PROC_ADDR_SPACE));
            }
        }
        return currentProgramCounter + 1;
        break;
    case EXTERN_YARASCANNER_SCAN_ALL_AOE:
        {
            PluginCallHandlerParams_YaraScanner_ScanAllAddrSpaces params;
            STATUS status = pluginCallManager.call<PluginCallHandlerParams_YaraScanner_ScanAllAddrSpaces>(
                PLUGIN_ID__YARASCANNER,
                FUNCTION_ID__YARASCANNER__SCAN_ALL_ADDR_SPACES,
                &params
            ) THROWS(PluginCallException);
            if (status != STATUS_SUCCESSFUL)
            {
                throw PluginCallException("Called external plugin function exited with an error.",
                                          status,
                                          PLUGIN_ID__YARASCANNER,
                                          PLUGIN_NAME__YARASCANNER,
                                          FUNCTION_ID__YARASCANNER__SCAN_PROC_ADDR_SPACE,
                                          FUNCTION_NAME__YARASCANNER__SCAN_PROC_ADDR_SPACE);
            }
        }
        return currentProgramCounter + 1;
        break;


    /* Write Event */
    case WRITE_EVENT:
        return STATUS_WRITE_EVENT;
        break;
    case WRITE_EVENT_SUPPRESS:
        return STATUS_WRITE_EVENT_SUPPRESS;
        break;
    case DETERMINE_ALL_WRITE_EVENT:
        return STATUS_DETERMINE_ALL_WRITE_EVENT;
        break;
    case DETERMINE_ALL_WRITE_EVENT_SUPPRESS:
        return STATUS_DETERMINE_ALL_WRITE_EVENT_SUPPRESS;
        break;
    case DETERMINE_ALL_DRAK_WRITE_EVENT:
        return STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT;
        break;
    case DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS:
        return STATUS_DETERMINE_ALL_DRAK_WRITE_EVENT_SUPPRESS;
        break;


    /* Provider Activation */
    case PROVIDER_INIT_ALL:
        this->providerClassManager->init(false) THROWS(VmiException, SymbolException, TrapManagerException);
        return currentProgramCounter + 1;
        break;
    case PROVIDER_INIT_ALL_DRAK:
        this->providerClassManager->init(true) THROWS(VmiException, SymbolException, TrapManagerException);
        return currentProgramCounter + 1;
        break;
    case PROVIDER_INIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->init(this->drakvuf, false) THROWS(VmiException, SymbolException, RunTimeException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_INIT_DRAK:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->init(this->drakvuf, true) THROWS(VmiException, SymbolException, RunTimeException);
        }
        return currentProgramCounter + 1;
        break;

    case PROVIDER_UPDATE_ALL:
        this->providerClassManager->update(false) THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case PROVIDER_UPDATE_ALL_DRAK:
        this->providerClassManager->update(true) THROWS(VmiException, SymbolException, RunTimeException);
        return currentProgramCounter + 1;
        break;
    case PROVIDER_UPDATE:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->update(this->drakvuf, false) THROWS(VmiException, SymbolException, RunTimeException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_UPDATE_DRAK:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->update(this->drakvuf, true) THROWS(VmiException, SymbolException, RunTimeException);
        }
        return currentProgramCounter + 1;
        break;

    case PROVIDER_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;

    case PROVIDER_ENABLE:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->enable();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ENABLE_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->enable();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ENABLE_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->enable();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ENABLE_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->enable();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DISABLE:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->disable();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DISABLE_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->disable();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DISABLE_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->disable();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DISABLE_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->disable();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_LEVEL:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->setLevelFilter((UINT8) this->unsignedNumbers[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_LEVEL_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->setLevelFilter((UINT8) this->unsignedNumbers[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_LEVEL_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->setLevelFilter((UINT8) this->unsignedNumbers[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_LEVEL_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->setLevelFilter((UINT8) this->unsignedNumbers[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_ANY_KEYWORDS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->setAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_ANY_KEYWORDS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->setAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_ANY_KEYWORDS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->setAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_ANY_KEYWORDS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->setAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ADD_ANY_KEYWORDS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->addAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ADD_ANY_KEYWORDS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->addAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ADD_ANY_KEYWORDS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->addAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ADD_ANY_KEYWORDS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->addAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DEL_ANY_KEYWORDS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->deleteAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DEL_ANY_KEYWORDS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->deleteAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DEL_ANY_KEYWORDS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->deleteAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DEL_ANY_KEYWORDS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->deleteAnyKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_ALL_KEYWORDS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->setAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_ALL_KEYWORDS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->setAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_ALL_KEYWORDS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->setAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SET_ALL_KEYWORDS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->setAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ADD_ALL_KEYWORDS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->addAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ADD_ALL_KEYWORDS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->addAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ADD_ALL_KEYWORDS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->addAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_ADD_ALL_KEYWORDS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->addAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DEL_ALL_KEYWORDS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->deleteAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DEL_ALL_KEYWORDS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->deleteAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DEL_ALL_KEYWORDS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->deleteAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_DEL_ALL_KEYWORDS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->deleteAllKeywordsFilter(this->flagFields[instruction.secondParamIndex]);
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
        case PROVIDER_SUPPRESS_POSITIVE_REQUESTS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->suppressPositiveEnableRequests();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SUPPRESS_POSITIVE_REQUESTS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->suppressPositiveEnableRequests();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SUPPRESS_POSITIVE_REQUESTS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->suppressPositiveEnableRequests();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SUPPRESS_POSITIVE_REQUESTS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->suppressPositiveEnableRequests();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_NOT_SUPPRESS_POSITIVE_REQUESTS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->notSuppressPositiveEnableRequests();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_NOT_SUPPRESS_POSITIVE_REQUESTS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->notSuppressPositiveEnableRequests();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_NOT_SUPPRESS_POSITIVE_REQUESTS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->notSuppressPositiveEnableRequests();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_NOT_SUPPRESS_POSITIVE_REQUESTS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->notSuppressPositiveEnableRequests();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SUPPRESS_NEGATIVE_REQUESTS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->suppressNegativeEnableRequests();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SUPPRESS_NEGATIVE_REQUESTS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->suppressNegativeEnableRequests();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SUPPRESS_NEGATIVE_REQUESTS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->suppressNegativeEnableRequests();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_SUPPRESS_NEGATIVE_REQUESTS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->suppressNegativeEnableRequests();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_NOT_SUPPRESS_NEGATIVE_REQUESTS:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->notSuppressNegativeEnableRequests();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_NOT_SUPPRESS_NEGATIVE_REQUESTS_START_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->notSuppressNegativeEnableRequests();
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_NOT_SUPPRESS_NEGATIVE_REQUESTS_END_EDIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->notSuppressNegativeEnableRequests();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;
    case PROVIDER_NOT_SUPPRESS_NEGATIVE_REQUESTS_COMMIT:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->resetPreperation();
            providerClass->notSuppressNegativeEnableRequests();
            providerClass->commit(this->drakvuf, this->trapManager, this->providerEnableCallbackInjector) THROWS(RunTimeException, TrapManagerException);
        }
        return currentProgramCounter + 1;
        break;

    case PROVIDER_RUNDOWN:
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            providerClass->rundown(this->providerEnableCallbackInjector) THROWS(RunTimeException);
        }
        return currentProgramCounter + 1;
        break;

    case PROVIDER_PRINT_ALL:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
            this->printAllProviderClasses();
        return currentProgramCounter + 1;
        break;
    case PROVIDER_PRINT:
        if (Logger::shouldDebugMessageBeLogged(VERBOSITY_1))
        {
            EtwProviderClass* providerClass = this->providerClassManager->getProviderClass(this->guids[instruction.firstParamIndex]);
            this->printProviderClass(providerClass);
        }
        return currentProgramCounter + 1;
        break;


    default:
        {
            throw ExecutionException("Invalid OpCode", currentProgramCounter, instruction.toCppStr());
        }
        break;
    }
    }
    catch (const OutOfRangeException& caughtException)
    {
        throw ExecutionException("Referenced variable does not exist.", caughtException, currentProgramCounter, instruction.toCppStr());
    }
    catch (const EventFieldNotAvailableException& caughtException)
    {
        throw ExecutionException("Access on ETW event field that is not determined yet.", caughtException, currentProgramCounter, instruction.toCppStr());
    }
    catch (const VmiException& caughtException)
    {
        throw ExecutionException("VMI Error.", caughtException, currentProgramCounter, instruction.toCppStr());
    }
    catch (const SymbolException& caughtException)
    {
        throw ExecutionException("Missing Symbol Information.", caughtException, currentProgramCounter, instruction.toCppStr());
    }
    catch (const EtwProviderClassException& caughtException)
    {
        throw ExecutionException("Invalid ETW Provider Class Name / GUID.", caughtException, currentProgramCounter, instruction.toCppStr());
    }
    catch (const TrapManagerException& caughtException)
    {
        throw ExecutionException("Could not register a trap / breakpoint.", caughtException, currentProgramCounter, instruction.toCppStr());
    }
    catch (const PluginCallException& caughtException)
    {
        throw ExecutionException("Could not call a function in an external plugin.", caughtException, currentProgramCounter, instruction.toCppStr());
    }
}


VOID EtwEventMonProcessor::writeEvent()
{
    LOG_RESULT_OBJ_EX(this->event, this->resultPrintFormat, this->printUnusedFields);

    if (this->binaryOutStream != nullptr)
        this->event.write(this->binaryOutStream, this->noBuffering);

    this->writtenEventCount++;
}


VOID EtwEventMonProcessor::determineAll() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    if (!(this->event.isCpuIdAlreadyDetermined()))
        this->determineCpuID() THROWS(VmiException);
    if (!(this->event.isIrqlAlreadyDetermined()))
        this->determineIRQL() THROWS(VmiException);
    if (!(this->event.isThreadIdAlreadyDetermined()))
        this->determineThreadID() THROWS(VmiException);
    if (!(this->event.isProcessIdAlreadyDetermined()))
        this->determineProcessID() THROWS(VmiException);
    if (!(this->event.isParentProcessIdAlreadyDetermined()))
        this->determineParentProcessID() THROWS(VmiException);
    if (!(this->event.isProcessNameAlreadyDetermined()))
        this->determineProcessName() THROWS(VmiException, RunTimeException);
    if (!(this->event.isImagePathNameAlreadyDetermined()))
        this->determineImagePathName() THROWS(VmiException, RunTimeException);

    if (!(this->event.isProviderClassGuidAlreadyDetermined()))
        this->determineProviderClassGUID() THROWS(VmiException, SymbolException, RunTimeException);

    if (!(this->event.isEventIdAlreadyDetermined()))
        this->determineEventID() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventVersionAlreadyDetermined()))
        this->determineEventVersion() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventChannelAlreadyDetermined()))
        this->determineEventChannel() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventLevelAlreadyDetermined()))
        this->determineEventLevel() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventOpcodeAlreadyDetermined()))
        this->determineEventOpcode() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventTaskAlreadyDetermined()))
        this->determineEventTask() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.areEventKeywordsAlreadyDetermined()))
        this->determineEventKeywords() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);

    if (!(this->event.isPayloadAlreadyDetermined()))
        this->determinePayload() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
}

VOID EtwEventMonProcessor::determineAllViaDrak() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    if (!(this->event.isCpuIdAlreadyDetermined()))
        this->determineCpuIDViaDrak() THROWS(VmiException);
    if (!(this->event.isIrqlAlreadyDetermined()))
        this->determineIRQLViaDrak() THROWS(VmiException);
    if (!(this->event.isThreadIdAlreadyDetermined()))
        this->determineThreadIDViaDrak() THROWS(VmiException);
    if (!(this->event.isProcessIdAlreadyDetermined()))
        this->determineProcessIDViaDrak() THROWS(VmiException);
    if (!(this->event.isParentProcessIdAlreadyDetermined()))
        this->determineParentProcessIDViaDrak() THROWS(VmiException);
    if (!(this->event.isProcessNameAlreadyDetermined()))
        this->determineProcessNameViaDrak() THROWS(VmiException);
    if (!(this->event.isImagePathNameAlreadyDetermined()))
        this->determineImagePathNameViaDrak() THROWS(VmiException, RunTimeException);

    if (!(this->event.isProviderClassGuidAlreadyDetermined()))
        this->determineProviderClassGUID() THROWS(VmiException, SymbolException, RunTimeException);

    if (!(this->event.isEventIdAlreadyDetermined()))
        this->determineEventID() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventVersionAlreadyDetermined()))
        this->determineEventVersion() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventChannelAlreadyDetermined()))
        this->determineEventChannel() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventLevelAlreadyDetermined()))
        this->determineEventLevel() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventOpcodeAlreadyDetermined()))
        this->determineEventOpcode() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.isEventTaskAlreadyDetermined()))
        this->determineEventTask() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
    if (!(this->event.areEventKeywordsAlreadyDetermined()))
        this->determineEventKeywords() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);

    if (!(this->event.isPayloadAlreadyDetermined()))
        this->determinePayload() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
}



// Determine Context
//
//      kpcrAddr        = int(pykd.rdmsr(0xC000_0101))                                          # [GS]                 : KPCR*
//      kprcbAddr       = int(kpcrAddr + 0x180)                                                 # KPCR.Prcb            : KPRCB
//      eThreadObjAddr  = int(pykd.ptrPtr(kprcbAddr + 0x8))                                     # KPRCB.CurrentThread  : ETHREAD*
//      eProcessObjAddr = int(pykd.ptrPtr(eThreadObjAddr + 0x0 + 0x220))                        # ETHREAD.tcb.Process  : EPROCESS*
//
//      cpuID     = int(pykd.ptrDWord(kprcbAddr + 0x24))                                        # KPRCB.Number               : UINT32
//      irql      = int(pykd.ptrByte(kpcrAddr + 0x50))                                          # KPCR.Irql                  : UINT8
//      threadID  = int(pykd.ptrQWord(eThreadObjAddr + 0x478 + 0x8))                            # ETHREAD.Cid.UniqueThread   : UINT64
//      processID = int(pykd.ptrQWord(eThreadObjAddr + 0x478 + 0x0))                            # ETHREAD.Cid.UniqueProcess  : UINT64
//      imageName = str(pykd.loadChars(eProcessObjAddr + 0x5A8, 15)).rstrip('\0')               # EPROCESS.ImageFileName     : CHAR8[15]
//
//      imageFileObjAddr = int(pykd.ptrPtr(eProcessObjAddr + 0x5A0))                            # EPROCESS.ImageFilePointer  : FILE_OBJECT*
//      if imageFileObjAddr != 0:
//          imageFileName = str(pykd.loadWStr(pykd.ptrPtr(imageFileObjAddr + 0x58 + 0x8)))      # FILE_OBJECT.FileName.Buffer  : WCHAR*
//          imageName = imageFileName.rsplit('\\', 1)[-1]
//      else:
//          imageFileName = "NA"

VirtAddr64 EtwEventMonProcessor::getKpcrAddr()
{
    if (this->kpcrAddr == NULLADDR64)
    {
        // kpcrAddr = int(pykd.rdmsr(0xC000_0101))      # [GS] : KPCR*

        this->kpcrAddr = this->trapInfo->regs->gs_base;
    }
    return this->kpcrAddr;
}

#define OFFSET__KPCR__PRCB 0x180

VirtAddr64 EtwEventMonProcessor::getKprcbAddr()
{
    if (this->kprcbAddr == NULLADDR64)
    {
        // kprcbAddr = int(kpcrAddr + 0x180)    # KPCR.Prcb : KPRCB

        this->kprcbAddr = this->getKpcrAddr() + OFFSET__KPCR__PRCB;
    }
    return this->kprcbAddr;
}

#define OFFSET__KPRCB__CURRENT_THREAD 0x8

VirtAddr64 EtwEventMonProcessor::getEThreadAddr() THROWS(VmiException, SymbolException)
{
    if (this->eThreadAddr == NULLADDR64)
    {
        VmiStatus status;

        // eThreadObjAddr = int(pykd.ptrPtr(kprcbAddr + 0x8))       # KPRCB.CurrentThread : ETHREAD*

        VirtAddr64 currentThread = this->getKprcbAddr() + OFFSET__KPRCB__CURRENT_THREAD;

        status = vmi_read_64_va(this->vmiLock, currentThread, this->pid, &(this->eThreadAddr));
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not access KPRCB.CurrentThread", status, currentThread);
        }
    }
    return this->eThreadAddr;
}

#define OFFSET__ETHREAD__TCB      0x0
#define OFFSET__KTHREAD__PROCESS  0x220

VirtAddr64 EtwEventMonProcessor::getEProcessAddr() THROWS(VmiException, SymbolException)
{
    if (this->eProcessAddr == NULLADDR64)
    {
        VmiStatus status;

        // eProcessObjAddr = int(pykd.ptrPtr(eThreadObjAddr + 0x0 + 0x220))     # ETHREAD.tcb.Process  : EPROCESS*

        VirtAddr64 process = this->getEThreadAddr() + OFFSET__ETHREAD__TCB + OFFSET__KTHREAD__PROCESS THROWS(VmiException);

        status = vmi_read_64_va(this->vmiLock, process, this->pid, &(this->eProcessAddr));
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not access ETHREAD.tcb.Process", status, process);
        }
    }
    return this->eProcessAddr;
}



#define OFFSET__KPRCB__NUMBER                0x24
#define OFFSET__KPCR__IRQL                   0x50
#define OFFSET__ETHREAD__CID                 0x478
#define OFFSET__CID__UNIQUE_THREAD           0x8
#define OFFSET__CID__UNIQUE_PROCESS          0x0
#define OFFSET__EPROCESS__INHERITED_PID      0 //?
#define OFFSET__EPROCESS__IMAGE_FILE_NAME    0x5A8
#define OFFSET__EPROCESS__IMAGE_FILE_POINTER 0x5A0
#define OFFSET__FILE_OBJECT__FILE_NAME       0x58
#define OFFSET__UNICODE_STRING__BUFFER       0x8
#define OFFSET__UNICODE_STRING__LENGTH       0x0

VOID EtwEventMonProcessor::determineCpuID() THROWS(VmiException, SymbolException)
{
    VmiStatus status;

    // cpuID = int(pykd.ptrDWord(kprcbAddr + 0x24))     # KPRCB.Number : UINT32

    VirtAddr64 cpuIDAddr = this->getKprcbAddr() + OFFSET__KPRCB__NUMBER;

    UINT32 cpuID;
    status = vmi_read_32_va(this->vmiLock, cpuIDAddr, this->pid, &cpuID);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access KPRCB.Number", status, cpuIDAddr);
    }

    this->event.setCpuID(cpuID);
}

VOID EtwEventMonProcessor::determineIRQL() THROWS(VmiException, SymbolException)
{
    VmiStatus status;

    // irql = int(pykd.ptrByte(kpcrAddr + 0x50))        # KPCR.Irql : UINT8

    VirtAddr64 irqlAddr = this->getKpcrAddr() + OFFSET__KPCR__IRQL;

    UINT8 irql;
    status = vmi_read_8_va(this->vmiLock, irqlAddr, this->pid, &irql);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access KPCR.Irql", status, irqlAddr);
    }

    this->event.setIrql(irql);
}

VOID EtwEventMonProcessor::determineThreadID() THROWS(VmiException, SymbolException)
{
    VmiStatus status;

    // threadID = int(pykd.ptrQWord(eThreadObjAddr + 0x478 + 0x8))      # ETHREAD.Cid.UniqueThread : UINT64

    VirtAddr64 threadIDAddr = this->getEThreadAddr() + OFFSET__ETHREAD__CID + OFFSET__CID__UNIQUE_THREAD THROWS(VmiException);

    UINT64 threadID;
    status = vmi_read_64_va(this->vmiLock, threadIDAddr, this->pid, &threadID);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ETHREAD.Cid.UniqueThread", status, threadIDAddr);
    }

    this->event.setThreadID(threadID);
}

VOID EtwEventMonProcessor::determineProcessID() THROWS(VmiException, SymbolException)
{
    VmiStatus status;

    // processID = int(pykd.ptrQWord(eThreadObjAddr + 0x478 + 0x0))     # ETHREAD.Cid.UniqueProcess : UINT64

    VirtAddr64 processIDAddr = this->getEThreadAddr() + OFFSET__ETHREAD__CID + OFFSET__CID__UNIQUE_THREAD THROWS(VmiException);

    UINT64 processID;
    status = vmi_read_64_va(this->vmiLock, processIDAddr, this->pid, &processID);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access ETHREAD.Cid.UniqueProcess", status, processIDAddr);
    }

    this->event.setProcessID(processID);
}

VOID EtwEventMonProcessor::determineParentProcessID() THROWS(VmiException, SymbolException)
{
    VmiStatus status;

    // parentProcessID = int(pykd.ptrQWord(eProcessObjAddr + ?))     # EPROCESS.InheritedPid : UINT64

    VirtAddr64 parentProcessIDAddr = this->getEProcessAddr() + OFFSET__EPROCESS__INHERITED_PID THROWS(VmiException);

    UINT64 parentProcessID;
    status = vmi_read_64_va(this->vmiLock, parentProcessIDAddr, this->pid, &parentProcessID);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access EPROCESS.InheritedPid", status, parentProcessIDAddr);
    }

    this->event.setParentProcessID(parentProcessID);
}

VOID EtwEventMonProcessor::determineProcessName() THROWS(VmiException, SymbolException, RunTimeException)
{
    VmiStatus status;

    // imageName = str(pykd.loadChars(eProcessObjAddr + 0x5A8, 15)).rstrip('\0')    # EPROCESS.ImageFileName : CHAR8[15]

    VirtAddr64 processNameAddr = this->getEProcessAddr() + OFFSET__EPROCESS__IMAGE_FILE_NAME THROWS(VmiException);

    CHAR8* processName = this->eventHeaderPool.allocateString8(16) THROWS(RunTimeException);
    status = vmi_read_va(this->vmiLock, processNameAddr, this->pid, 15, &processName, nullptr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access EPROCESS.ImageFileName", status, processNameAddr);
    }
    processName[15] = '\0';

    this->event.setProcessName(processName);
}

VOID EtwEventMonProcessor::determineImagePathName() THROWS(VmiException, SymbolException, RunTimeException)
{
    VmiStatus status;

    // imageFileObjAddr = int(pykd.ptrPtr(eProcessObjAddr + 0x5A0))                            # EPROCESS.ImageFilePointer  : FILE_OBJECT*
    // if imageFileObjAddr != 0:
    //     imageFileName = str(pykd.loadWStr(pykd.ptrPtr(imageFileObjAddr + 0x58 + 0x8)))      # FILE_OBJECT.FileName.Buffer  : WCHAR*
    //     imageName     = imageFileName.rsplit('\\', 1)[-1]
    // else:
    //     imageFileName = "NA"

    VirtAddr64 imageFilePointerAddr = this->getEProcessAddr() + OFFSET__EPROCESS__IMAGE_FILE_NAME THROWS(VmiException);

    VirtAddr64 imageFileObjectAddr;
    status = vmi_read_64_va(this->vmiLock, imageFilePointerAddr, this->pid, &imageFileObjectAddr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access EPROCESS.ImageFilePointer", status, imageFilePointerAddr);
    }

    VirtAddr64 imageFileNameSizeAddr = imageFileObjectAddr + OFFSET__FILE_OBJECT__FILE_NAME + OFFSET__UNICODE_STRING__LENGTH;

    SIZE64 imageFileNameSize;
    status = vmi_read_64_va(this->vmiLock, imageFileNameSizeAddr, this->pid, &imageFileNameSize);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access FILE_OBJECT.FileName.Length", status, imageFileNameSizeAddr);
    }

    VirtAddr64 imageFileNameBufferAddr = imageFileObjectAddr + OFFSET__FILE_OBJECT__FILE_NAME + OFFSET__UNICODE_STRING__BUFFER;

    VirtAddr64 imageFileNameAddr;
    status = vmi_read_64_va(this->vmiLock, imageFileNameBufferAddr, this->pid, &imageFileNameAddr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not access FILE_OBJECT.FileName.Buffer", status, imageFileNameBufferAddr);
    }

    CHAR16* imageFileName = this->eventHeaderPool.allocateString16(imageFileNameSize / sizeof(CHAR16)) THROWS(RunTimeException);
    status = vmi_read_va(this->vmiLock, imageFileNameAddr, this->pid, imageFileNameSize, &imageFileName, nullptr);
    if (status != VMI_SUCCESS)
    {
        throw VmiException("Could not read 16 Bit string from FILE_OBJECT.FileName.Buffer", status, imageFileNameAddr);
    }

    this->event.setImagePathName(imageFileName);
}



VOID EtwEventMonProcessor::determineCpuIDViaDrak()
{
    this->event.setCpuID(this->trapInfo->vcpu);
}

VOID EtwEventMonProcessor::determineIRQLViaDrak()
{
    UINT8 irql;
    BOOL status = drakvuf_get_current_irql(this->drakvuf, this->trapInfo, &irql);
    if (!status)
    {
        irql = UNDEFINED8;
    }

    this->event.setIrql(irql);
}

VOID EtwEventMonProcessor::determineThreadIDViaDrak()
{
    this->event.setThreadID(this->trapInfo->proc_data.tid);
}

VOID EtwEventMonProcessor::determineProcessIDViaDrak()
{
    this->event.setProcessID(this->trapInfo->proc_data.pid);
}

VOID EtwEventMonProcessor::determineParentProcessIDViaDrak()
{
    this->event.setParentProcessID(this->trapInfo->proc_data.ppid);
}

VOID EtwEventMonProcessor::determineProcessNameViaDrak()
{
    const CHAR8* imagePathName = this->trapInfo->proc_data.name;
    const CHAR8* processName = this->trapInfo->proc_data.name + strlen(this->trapInfo->proc_data.name);
    while (processName > imagePathName && *processName != '\\')
    {
        processName--;
    }
    if (*processName == '\\')
    {
        processName++;
    }
    this->event.setProcessName(processName);
}

VOID EtwEventMonProcessor::determineImagePathNameViaDrak() THROWS(RunTimeException)
{
    if (strcmp(this->trapInfo->proc_data.name, "System") == 0)
    {
        this->event.setImagePathName(u"\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe");
    }
    else if (strcmp(this->trapInfo->proc_data.name, "Registry") == 0)
    {
        this->event.setImagePathName(u"\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe");
    }
    else
    {
        // The use of DataPool here is only intended for the CSTR8 -> CSTR16 conversation.
        LENGTH32 imagePathNameLength = strlen(this->trapInfo->proc_data.name);
        CHAR16* imagePathName = this->eventHeaderPool.allocateString16(imagePathNameLength) THROWS(RunTimException);
        for (UINT32 i = 0; i < imagePathNameLength; i++)
        {
            imagePathName[i] = (CHAR16) this->trapInfo->proc_data.name[i];
        }
        imagePathName[imagePathNameLength] = u'\0';
        this->event.setImagePathName(imagePathName);

    }
}



// Determine ProviderClassGUID
// # Parameter 1: RegObjPtr (KM) / RegHandle (UM)
// providerRegistrationObjectAddr = int(pykd.reg("rcx"))                                      # [RCX]                    : ETW_REG_ENTRY*
// providerClassObjectAddr        = int(pykd.ptrPtr(providerRegistrationObjectAddr + 32))     # ETW_REG_ENTRY.GuidEntry  : GUID_ENTRY*
// providerClassGUID              = bytes(pykd.loadBytes(providerClassObjectAddr + 40, 16))   # GUID_ENTRY.Guid          : GUID

#define ARG__REG_OBJ_PTR 1

#define OFFSET__ETW_REG_ENTRY__GUID_ENTRY 32
#define OFFSET__GUID_ENTRY__GUID          40

VOID EtwEventMonProcessor::determineProviderClassGUID() THROWS(VmiException, SymbolException, RunTimeException)
{
    VmiStatus status;

    UINT8 regHandleParamNumber = UNDEFINED8;

    switch (this->event.getExtractionMethod())
    {
        case EXTRACTION_METHOD__KM__ETW_WRITE_EX__64:
            regHandleParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_WRITE_EX__REG_HANDLE].getNumber() THROWS(SymbolException);
            break;
        case EXTRACTION_METHOD__UM__ETWP_EVENT_WRITE_FULL__64:
            regHandleParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__REG_HANDLE].getNumber() THROWS(SymbolException);
            break;
        default:
            throw RunTimeException("invalid extraction mode");
            break;
    }

    UINT64 regHandle = (UINT64) drakvuf_get_function_argument(this->drakvuf,
                                                              trapInfo,
                                                              regHandleParamNumber);

    if (regHandle != 0)
    {
        GUID providerClassGUID;
        if (isWin64UserSpaceAddress(trapInfo->regs->rip))
        {
            // User Mode Reg Handle
            //(https://www.geoffchappell.com/studies/windows/win32/ntdll/api/etw/evntsup/reghandle.htm)
            //(https://www.geoffchappell.com/studies/windows/win32/ntdll/api/etw/evntsup/registration_entry.htm)
            VirtAddr64 userModeProviderRegistrationObjectAddr = (VirtAddr64) (regHandle & 0x0000'FFFF'FFFF'FFFFUL);

            OFFSET64 etwRegistrationEntryProviderGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NTDLL__ETW_REGISTRATION_ENTRY__PROVIDER_GUID].getOffset() THROWS(SymbolException);
            VirtAddr64 providerClassGuidAddr = userModeProviderRegistrationObjectAddr + etwRegistrationEntryProviderGuidOffset;

            status = vmi_read_va(this->vmiLock, providerClassGuidAddr, pid, sizeof(GUID), &providerClassGUID, nullptr);
            if (status != VMI_SUCCESS)
            {
                throw VmiException("Could not access ETW_REGISTRATION_ENTRY.ProviderGuid", status, providerClassGuidAddr);
            }
        }
        else
        {
            // Kernel Mode Reg Handle
            // (https://www.geoffchappell.com/studies/windows/km/ntoskrnl/inc/ntos/etwp/etw_reg_entry/index.htm)
            VirtAddr64 kernelModeProviderRegistrationObjectAddr = (VirtAddr64) regHandle;

            OFFSET64 etwRegEntryGuidEntryOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_REG_ENTRY__GUID_ENTRY].getOffset() THROWS(SymbolException);
            VirtAddr64 guidEntryAddr = kernelModeProviderRegistrationObjectAddr + etwRegEntryGuidEntryOffset;

            VirtAddr64 providerClassObjectAddr = NULLADDR64;
            status = vmi_read_64_va(this->vmiLock, guidEntryAddr, pid, &providerClassObjectAddr);
            if (status != VMI_SUCCESS)
            {
                throw VmiException("Could not access ETW_REG_ENTRY.GuidEntry", status, guidEntryAddr);
            }

            OFFSET64 etwGuidEntryGuidOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__ETW_GUID_ENTRY__GUID].getOffset() THROWS(SymbolException);
            VirtAddr64 providerClassGuidAddr = providerClassObjectAddr + etwGuidEntryGuidOffset;

            status = vmi_read_va(this->vmiLock, providerClassGuidAddr, pid, sizeof(GUID), &providerClassGUID, nullptr);
            if (status != VMI_SUCCESS)
            {
                throw VmiException("Could not access ETW_GUID_ENTRY.Guid", status, providerClassGuidAddr);
            }
        }

        this->event.setProviderClassGUID(providerClassGUID);

        if (this->providerHandleZeroingProtectionMap != nullptr)
        {
            try
            {
                UINT32     processID = isWin64UserSpaceAddress(trapInfo->regs->rip) ? trapInfo->proc_data.pid : SYSTEM_PROCESS;
                VirtAddr64 retAddr   = this->getFunctionCallReturnAddr() THROWS(VmiException);
                (*(this->providerHandleZeroingProtectionMap))[Pair<UINT32, VirtAddr64>(processID, retAddr)]
                    = providerClassGUID;
            }
            catch(const VmiException& caughtException)
            {
                throw VmiException("Caching mechanism of Provider Handle Zeroing Protection failed (Event Extraction).",
                                   caughtException);
            }
        }
    }
    else if (this->providerHandleZeroingProtectionMap != nullptr)
    {
        try
        {
            UINT32     processID = isWin64UserSpaceAddress(trapInfo->regs->rip) ? trapInfo->proc_data.pid : SYSTEM_PROCESS;
            VirtAddr64 retAddr   = this->getFunctionCallReturnAddr();
            GUID providerClassGUID = this->providerHandleZeroingProtectionMap->at(Pair<UINT32, VirtAddr64>(processID, retAddr))
                                                                                  THROWS(OutOfRangeException, VmiException);

            this->event.setProviderClassGUID(providerClassGUID);

            if (this->providerHandleZeroingProtectionWarning)
            {
                LOG_WARNING(HEAD | INSERT | FLUSH, "ETW provider handle is NULL (Event Extraction).\n"
                                                   "This indicates that internal data of the ETW provider component was (maliciously) manipulated.\n"
                                                   "Provider Handle Zeroing Protection has restored the origin handle value from cache.\n");
            }
        }
        catch(const OutOfRangeException& caughtException)
        {
            throw VmiException("Could not determine ETW provider class GUID because the provider handle is NULL (Event Extraction).\n"
                               "This indicates that internal data of the ETW provider component was (maliciously) manipulated.\n"
                               "Provider Handle Zeroing Protection is enabled but could not cache the origin handle value.",
                               caughtException);
        }
        catch(const VmiException& caughtException)
        {
            throw VmiException("Could not determine ETW provider class GUID because the provider handle is NULL (Event Extraction).\n"
                               "This indicates that internal data of the ETW provider component was (maliciously) manipulated.\n"
                               "Provider Handle Zeroing Protection is enabled but failed.",
                               caughtException);
        }
    }
    else
    {
        throw VmiException("Could not determine ETW provider class GUID because the provider handle is NULL (Event Extraction).\n"
                           "This indicates that internal data of the ETW provider component was (maliciously) manipulated.");
    }
}



// Determine EventDescriptor
// # Parameter 2: EventDescriptor
// eventDescriptorAddr = int(pykd.reg("rdx"))                              # [RDX] : EVENT_DESCRIPTOR*
// eventDescriptor     = bytes(pykd.loadBytes(eventDescriptorAddr, 16))

#define ARG__EVENT_DESCRIPTOR 2

EtwEventDescriptor& EtwEventMonProcessor::getEventDescriptor() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    if (this->eventDescriptor.eventID == 0)
    {
        VmiStatus status;

        UINT8 eventDescriptorParamNumber = UNDEFINED8;

        switch (this->event.getExtractionMethod())
        {
            case EXTRACTION_METHOD__KM__ETW_WRITE_EX__64:
                eventDescriptorParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_WRITE_EX__EVENT_DESCRIPTOR].getNumber() THROWS(SymbolException);
                break;
            case EXTRACTION_METHOD__UM__ETWP_EVENT_WRITE_FULL__64:
                eventDescriptorParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__EVENT_DESCRIPTOR].getNumber() THROWS(SymbolException);
                break;
            default:
                throw RunTimeException("invalid extraction mode");
                break;
        }

        VirtAddr64 eventDescriptorAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                    this->trapInfo,
                                                                                    eventDescriptorParamNumber);

        SIZE64 readBytes = 0;
        static VirtAddr64 lastPageFaultAddr         = NULLADDR64;
        static SINT32     lastPageFaultAddressSpace = UNDEFINED32;
        static UINT32     lastPageFaultThread       = UNDEFINED32;
        status = vmi_read_va(this->vmiLock,
                             eventDescriptorAddr,
                             this->pid,
                             sizeof(EtwEventDescriptor),
                             &(this->eventDescriptor),
                             &readBytes);
        if (status != VMI_SUCCESS || readBytes != sizeof(EtwEventDescriptor))
        {
            if (isWin64KernelSpaceAddress(this->trapInfo->regs->rip) ||
                (lastPageFaultAddressSpace == this->trapInfo->proc_data.pid &&
                 lastPageFaultAddr         == eventDescriptorAddr &&
                 lastPageFaultThread       == this->trapInfo->proc_data.tid))
            {
                throw VmiException("Could not read EVENT_DESCRIPTOR", status, eventDescriptorAddr);
            }
            else
            {
                lastPageFaultAddressSpace = trapInfo->proc_data.pid;
                lastPageFaultAddr         = eventDescriptorAddr;
                lastPageFaultThread       = trapInfo->proc_data.pid;
                status = vmi_request_page_fault(this->vmiLock, trapInfo->vcpu, eventDescriptorAddr, PAGE_FAULT_CAUSE__PAGE_NOT_PRESENT_WHILE_UM_READ);
                if (status != VMI_SUCCESS)
                {
                    throw VmiException("PageFault injection failed while reading EVENT_DESCRIPTOR.", status, eventDescriptorAddr);
                }
                throw PageFaultRequestedException();
            }
        }
    }
    return this->eventDescriptor;
}

VOID EtwEventMonProcessor::determineEventID() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    this->event.setEventID(this->getEventDescriptor().eventID)
                           THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
}

VOID EtwEventMonProcessor::determineEventVersion() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    this->event.setEventVersion(this->getEventDescriptor().eventVersion)
                                THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
}

VOID EtwEventMonProcessor::determineEventChannel() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    this->event.setEventChannel(this->getEventDescriptor().eventChannel)
                                THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
}

VOID EtwEventMonProcessor::determineEventLevel() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    this->event.setEventLevel(this->getEventDescriptor().eventLevel)
                              THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
}

VOID EtwEventMonProcessor::determineEventOpcode() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    this->event.setEventOpcode(this->getEventDescriptor().eventOpcode)
                               THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
}

VOID EtwEventMonProcessor::determineEventTask() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    this->event.setEventTask(this->getEventDescriptor().eventTask)
                             THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
}

VOID EtwEventMonProcessor::determineEventKeywords() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    this->event.setEventKeywords(this->getEventDescriptor().eventKeywords)
                                 THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException);
}



// # Parameter 4:   UserDataCount (EtwWrite)
// userDataCount = int(pykd.reg("r9"))             # [R9]  : UINT32
// # Parameter 7:   UserDataCount (EtwWriteEx)
// userDataCount = int(pykd.ptrDWord(pykd.reg("rsp") + 56))

// # Parameter 5:   UserData      (EtwWrite)
// eventDataDescriptorAddr = pykd.ptrPtr(pykd.reg("rsp") + 40)
// # Parameter 8:   UserData      (EtwWriteEx)
// eventDataDescriptorAddr = pykd.ptrPtr(pykd.reg("rsp") + 64)
// for i in range(0, userDataCount):
//     dataPtr  = int(pykd.ptrPtr(eventDataDescriptorAddr + i * 16 + 0x0))
//     dataSize = int(pykd.ptrDWord(eventDataDescriptorAddr + i * 16 + 0x8))
//     if dataSize > 0:
//          data = bytes(pykd.loadBytes(dataPtr, dataSize))
//          eventPayloadSize += dataSize
//          eventPayload.write(data)

#define ARG__USER_DATA_COUNT 7
#define ARG__USER_DATA       8

#define SIZE__EVENT_DATA_DESCRIPTOR 16

#define OFFSET__EVENT_DATA_DESCRIPTOR__DATA_PTR  0x0
#define OFFSET__EVENT_DATA_DESCRIPTOR__DATA_SIZE 0x8

VOID EtwEventMonProcessor::determinePayload() THROWS(VmiException, SymbolException, RunTimeException, PageFaultRequestedException)
{
    VmiStatus status;

    UINT8 userDataCountParamNumber = UNDEFINED8;
    UINT8 userDataParamNumber      = UNDEFINED8;
    SIZE8 eventDataDescriptorSize = UNDEFINED8;
    OFFSET8 ptrMemberOffset  = UNDEFINED8;
    OFFSET8 sizeMemberOffset = UNDEFINED8;

    switch (this->event.getExtractionMethod())
    {
        case EXTRACTION_METHOD__KM__ETW_WRITE_EX__64:
            userDataCountParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_WRITE_EX__USER_DATA_COUNT].getNumber() THROWS(SymbolException);
            userDataParamNumber      = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NT__ETW_WRITE_EX__USER_DATA].getNumber()       THROWS(SymbolException);
            eventDataDescriptorSize = EtwSymbols::STRUCTS[ETW_STRUCT_SYM__NT__EVENT_DATA_DESCRIPTOR].getSize() THROWS(SymbolException);
            ptrMemberOffset  = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__EVENT_DATA_DESCRIPTOR__PTR].getOffset()  THROWS(SymbolException);
            sizeMemberOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__EVENT_DATA_DESCRIPTOR__SIZE].getOffset() THROWS(SymbolException);
            break;

        case EXTRACTION_METHOD__UM__ETWP_EVENT_WRITE_FULL__64:
            userDataCountParamNumber = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__USER_DATA_COUNT].getNumber() THROWS(SymbolException);
            userDataParamNumber      = EtwSymbols::FUNCTION_PARAMETERS[ETW_PARAM_SYM__NTDLL__ETWP_EVENT_WRITE_FULL__USER_DATA].getNumber()       THROWS(SymbolException);
            eventDataDescriptorSize = EtwSymbols::STRUCTS[ETW_STRUCT_SYM__NTDLL__EVENT_DATA_DESCRIPTOR].getSize() THROWS(SymbolException);
            ptrMemberOffset  = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NTDLL__EVENT_DATA_DESCRIPTOR__PTR].getOffset()  THROWS(SymbolException);
            sizeMemberOffset = EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NTDLL__EVENT_DATA_DESCRIPTOR__SIZE].getOffset() THROWS(SymbolException);
            break;

        default:
            throw RunTimeException("invalid extraction mode");
            break;
    }

    COUNT32    userDataCount           = (COUNT32)    drakvuf_get_function_argument(this->drakvuf,
                                                                                    this->trapInfo,
                                                                                    userDataCountParamNumber);
    VirtAddr64 eventDataDescriptorAddr = (VirtAddr64) drakvuf_get_function_argument(this->drakvuf,
                                                                                    this->trapInfo,
                                                                                    userDataParamNumber);

    for (COUNT32 i = 0; i < userDataCount; i++)
    {
        VirtAddr64 dataPtr  = 0;
        SIZE32     dataSize = 0;

        VirtAddr64 dataPtrAddr  = eventDataDescriptorAddr + ptrMemberOffset;
        VirtAddr64 dataSizeAddr = eventDataDescriptorAddr + sizeMemberOffset;

        status = vmi_read_64_va(this->vmiLock, dataPtrAddr, this->pid, &dataPtr);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not read ETW event payload element pointer", status, dataPtrAddr);
        }

        status = vmi_read_32_va(this->vmiLock, dataSizeAddr, this->pid, &dataSize);
        if (status != VMI_SUCCESS)
        {
            throw VmiException("Could not read ETW event payload element size", status, dataSizeAddr);
        }

        if (dataSize > 0)
        {
            BYTE* eventPayloadDataBuffer = this->eventPayloadPool.allocate(dataSize) THROWS(RunTimeException);

            COUNT64 bytesRead = 0;
            static VirtAddr64 lastPageFaultAddr         = NULLADDR64;
            static SINT32     lastPageFaultAddressSpace = UNDEFINED32;
            static UINT32     lastPageFaultThread       = UNDEFINED32;
            status = vmi_read_va(this->vmiLock, dataPtr, this->pid, dataSize, eventPayloadDataBuffer, &bytesRead);
            if (status != VMI_SUCCESS || bytesRead != dataSize)
            {
                if (isWin64KernelSpaceAddress(this->trapInfo->regs->rip) ||
                    (lastPageFaultAddressSpace == this->trapInfo->proc_data.pid &&
                     lastPageFaultAddr         == dataPtr &&
                     lastPageFaultThread       == this->trapInfo->proc_data.tid))
                {
                    throw VmiException("Could not read ETW event payload element buffer", status, dataPtr);
                }
                else
                {
                    lastPageFaultAddressSpace = trapInfo->proc_data.pid;
                    lastPageFaultAddr         = dataPtr;
                    lastPageFaultThread       = trapInfo->proc_data.pid;
                    status = vmi_request_page_fault(this->vmiLock, trapInfo->vcpu, dataPtr, PAGE_FAULT_CAUSE__PAGE_NOT_PRESENT_WHILE_UM_READ);
                    if (status != VMI_SUCCESS)
                    {
                        throw VmiException("PageFault injection failed while reading ETW event payload element buffer.", status, dataPtr);
                    }
                    throw PageFaultRequestedException();
                }
            }
        }

        eventDataDescriptorAddr += eventDataDescriptorSize;
    }

    this->event.setPayload(this->eventPayloadPool.getBuffer(), this->eventPayloadPool.getUsedSpaceSize());
}



UINT32 EtwEventMonProcessor::vmiGetProcessIDByPID(IN const UINT32 targetPID) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_pid(this->drakvuf, targetPID, &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given PID", status, targetEProcessAddr);
    }

    SINT32 processPID = -1;
    status = drakvuf_get_process_pid(this->drakvuf, targetEProcessAddr, &processPID);
    if (!status || processPID < 0)
    {
        throw VmiException("Could not determine PID from EPROCESS", status, targetEProcessAddr);
    }

    return (UINT32) processPID;
}

UINT32 EtwEventMonProcessor::vmiGetProcessIDByHandle(IN const UINT64 targetProcessHandle) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_handle(this->drakvuf, this->trapInfo, targetProcessHandle,
                                           &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given process handle", status, targetEProcessAddr);
    }

    SINT32 processPID = -1;
    status = drakvuf_get_process_pid(this->drakvuf, targetEProcessAddr, &processPID);
    if (!status || processPID < 0)
    {
        throw VmiException("Could not determine PID from EPROCESS", status, targetEProcessAddr);
    }

    return (UINT32) processPID;
}

CppStr8 EtwEventMonProcessor::vmiGetProcessNameByPID(IN const UINT32 targetPID) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_pid(this->drakvuf, targetPID, &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given PID", status, targetEProcessAddr);
    }

    /* Caller must free the returned string buffer */
    CHAR8* processNameBuffer = drakvuf_get_process_name(this->drakvuf, targetEProcessAddr, false);
    if (processNameBuffer == nullptr)
    {
        throw VmiException("Could not determine process name from EPROCESS", status, targetEProcessAddr);
    }
    CppStr8 processName(processNameBuffer);
    delete processNameBuffer;

    return processName;
}

CppStr8 EtwEventMonProcessor::vmiGetProcessNameByHandle(IN const UINT64 targetProcessHandle) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_handle(this->drakvuf, this->trapInfo, targetProcessHandle,
                                           &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given process handle", status, targetEProcessAddr);
    }

    /* Caller must free the returned string buffer */
    CHAR8* processNameBuffer = drakvuf_get_process_name(this->drakvuf, targetEProcessAddr, false);
    if (processNameBuffer == nullptr)
    {
        throw VmiException("Could not determine process name from EPROCESS", status, targetEProcessAddr);
    }
    CppStr8 processName(processNameBuffer);
    delete processNameBuffer;

    return processName;
}

CppStr8 EtwEventMonProcessor::vmiGetProcessExecutablePathNameByPID(IN const UINT32 targetPID) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_pid(this->drakvuf, targetPID, &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given PID", status, targetEProcessAddr);
    }

    /* Caller must free the returned string buffer */
    CHAR8* exePathNameBuffer = drakvuf_get_process_name(this->drakvuf, targetEProcessAddr, true);
    if (exePathNameBuffer == nullptr)
    {
        throw VmiException("Could not determine executable path name from EPROCESS", status, targetEProcessAddr);
    }
    CppStr8 exePathName(exePathNameBuffer);
    delete exePathNameBuffer;

    if (exePathName == "System")
    {
        exePathName = "\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe";
    }
    else if (exePathName == "Registry")
    {
        exePathName = "\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe";
    }

    return exePathName;
}

CppStr8 EtwEventMonProcessor::vmiGetProcessExecutablePathNameByHandle(IN const UINT64 targetProcessHandle) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_handle(this->drakvuf, this->trapInfo, targetProcessHandle,
                                           &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given process handle", status, targetEProcessAddr);
    }

    /* Caller must free the returned string buffer */
    CHAR8* exePathNameBuffer = drakvuf_get_process_name(this->drakvuf, targetEProcessAddr, true);
    if (exePathNameBuffer == nullptr)
    {
        throw VmiException("Could not determine executable path name from EPROCESS", status, targetEProcessAddr);
    }
    CppStr8 exePathName(exePathNameBuffer);
    delete exePathNameBuffer;

    if (exePathName == "System")
    {
        exePathName = "\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe";
    }
    else if (exePathName == "Registry")
    {
        exePathName = "\\Device\\HarddiskVolume2\\Windows\\System32\\ntoskrnl.exe";
    }

    return exePathName;
}

CppStr8 EtwEventMonProcessor::vmiGetProcessCommandLineByPID(IN const UINT32 targetPID) THROWS(VmiException)
{
    BOOL status = false;
    VmiStatus vmiStatus = VMI_FAILURE;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_pid(this->drakvuf, targetPID, &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given PID", status, targetEProcessAddr);
    }

    VirtAddr64 pebAddr = NULLADDR64;
    VirtAddr64 pebPointerAddr = targetEProcessAddr + EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__EPROCESS__PEB].getOffset() THROWS(SymbolException);
    vmiStatus = vmi_read_addr_va(this->vmiLock, pebPointerAddr, targetPID, &pebAddr);
    if (vmiStatus != VMI_SUCCESS || pebAddr == NULLADDR64)
    {
        throw VmiException("Could not determine PEB address from EPROCESS.PEB", status, pebPointerAddr);
    }

    VirtAddr64 processParametersAddr = NULLADDR64;
    VirtAddr64 processParametersPointerAddr = pebAddr + EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__PEB__PROCESS_PARAMETERS].getOffset() THROWS(SymbolException);
    vmiStatus = vmi_read_addr_va(this->vmiLock, processParametersPointerAddr, targetPID, &processParametersAddr);
    if (vmiStatus != VMI_SUCCESS || pebAddr == NULLADDR64)
    {
        throw VmiException("Could not determine PROCESS_PARAMETERS address from PEB.ProcessParameters", status, processParametersPointerAddr);
    }

    VirtAddr64 commandLineAddr = processParametersAddr + EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__RTL_USER_PROCESS_PARAMETERS__COMMAND_LINE].getOffset() THROWS(SymbolException);
    /* Caller must free the returned string buffer */
    UnicodeString* commandLineBuffer = drakvuf_read_unicode_va(this->drakvuf, commandLineAddr, targetPID);
    if (commandLineBuffer == nullptr)
    {
        throw VmiException("Could not determine command line from RTL_USER_PROCESS_PARAMETERS.CommandLine", status, commandLineAddr);
    }
    CppStr8 commandLine((CHAR8*) commandLineBuffer->contents);
    delete commandLineBuffer;

    return commandLine;
}

CppStr8 EtwEventMonProcessor::vmiGetProcessCommandLineByHandle(IN const UINT64 targetProcessHandle) THROWS(VmiException, SymbolException)
{
    BOOL status         = false;
    VmiStatus vmiStatus = VMI_FAILURE;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_handle(this->drakvuf, this->trapInfo, targetProcessHandle,
                                           &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given process handle", status, targetEProcessAddr);
    }

    SINT32 targetPID = -1;
    status = drakvuf_get_process_pid(this->drakvuf, targetEProcessAddr, &targetPID);
    if (!status || targetPID < 0)
    {
        throw VmiException("Could not determine PID from EPROCESS", status, targetEProcessAddr);
    }

    VirtAddr64 pebAddr = NULLADDR64;
    VirtAddr64 pebPointerAddr = targetEProcessAddr + EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__EPROCESS__PEB].getOffset() THROWS(SymbolException);
    vmiStatus = vmi_read_addr_va(this->vmiLock, pebPointerAddr, targetPID, &pebAddr);
    if (vmiStatus != VMI_SUCCESS || pebAddr == NULLADDR64)
    {
        throw VmiException("Could not determine PEB address from EPROCESS.PEB", status, pebPointerAddr);
    }

    VirtAddr64 processParametersAddr = NULLADDR64;
    VirtAddr64 processParametersPointerAddr = pebAddr + EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__PEB__PROCESS_PARAMETERS].getOffset() THROWS(SymbolException);
    vmiStatus = vmi_read_addr_va(this->vmiLock, processParametersPointerAddr, targetPID, &processParametersAddr);
    if (vmiStatus != VMI_SUCCESS || pebAddr == NULLADDR64)
    {
        throw VmiException("Could not determine PROCESS_PARAMETERS address from PEB.ProcessParameters", status, processParametersPointerAddr);
    }

    VirtAddr64 commandLineAddr = processParametersAddr + EtwSymbols::STRUCT_MEMBERS[ETW_MEMBER_SYM__NT__RTL_USER_PROCESS_PARAMETERS__COMMAND_LINE].getOffset() THROWS(SymbolException);
    /* Caller must free the returned string buffer */
    UnicodeString* commandLineBuffer = drakvuf_read_unicode_va(this->drakvuf, commandLineAddr, targetPID);
    if (commandLineBuffer == nullptr)
    {
        throw VmiException("Could not determine command line from RTL_USER_PROCESS_PARAMETERS.CommandLine", status, commandLineAddr);
    }

    CppStr8 commandLine((CHAR8*) commandLineBuffer->contents);
    delete commandLineBuffer;

    return commandLine;
}

UINT32 EtwEventMonProcessor::vmiGetProcessUserIDByPID(IN const UINT32 targetPID) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_pid(this->drakvuf, targetPID, &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given PID", status, targetEProcessAddr);
    }

    /* Process userid or -1 on error */
    SINT64 userID = drakvuf_get_process_userid(this->drakvuf, targetEProcessAddr);
    if (userID < 0)
    {
        throw VmiException("Could not determine user ID from EPROCESS", status, targetEProcessAddr);
    }

    return (UINT32) userID;
}

UINT32 EtwEventMonProcessor::vmiGetProcessUserIDByHandle(IN const UINT64 targetProcessHandle) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_handle(this->drakvuf, this->trapInfo, targetProcessHandle,
                                           &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given process handle", status, targetEProcessAddr);
    }

    /* Process userid or -1 on error */
    SINT64 userID = drakvuf_get_process_userid(this->drakvuf, targetEProcessAddr);
    if (userID < 0)
    {
        throw VmiException("Could not determine user ID from EPROCESS", status, targetEProcessAddr);
    }

    return (UINT32) userID;
}

UINT32 EtwEventMonProcessor::vmiGetProcessPPIDByPID(IN const UINT32 targetPID) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_pid(this->drakvuf, targetPID, &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given PID", status, targetEProcessAddr);
    }

    SINT32 ppid = -1;
    status = drakvuf_get_process_ppid(this->drakvuf, targetEProcessAddr, &ppid);
    if (!status || ppid < 0)
    {
        throw VmiException("Could not determine parent process ID (PPID) from EPROCESS", status, targetEProcessAddr);
    }

    return (UINT32) ppid;
}

UINT32 EtwEventMonProcessor::vmiGetProcessPPIDByHandle(IN const UINT64 targetProcessHandle) THROWS(VmiException)
{
    BOOL status = false;

    VirtAddr64 targetEProcessAddr       = NULLADDR64;
    VirtAddr64 processRootPageTableAddr = NULLADDR64;
    status = drakvuf_get_process_by_handle(this->drakvuf, this->trapInfo, targetProcessHandle,
                                           &targetEProcessAddr, &processRootPageTableAddr);
    if (!status || targetEProcessAddr == NULLADDR64 || processRootPageTableAddr == NULLADDR64)
    {
        throw VmiException("Could not determine EPROCESS address by given process handle", status, targetEProcessAddr);
    }

    SINT32 ppid = -1;
    status = drakvuf_get_process_ppid(this->drakvuf, targetEProcessAddr, &ppid);
    if (!status || ppid < 0)
    {
        throw VmiException("Could not determine parent process ID (PPID) from EPROCESS", status, targetEProcessAddr);
    }

    return (UINT32) ppid;
}

CppStr8 EtwEventMonProcessor::vmiGetRegistryKeyPathNameByHandle(IN const UINT64 targetRegistryKeyHandle) THROWS(VmiException)
{
    /* Caller must free the returned string buffer */
    CHAR8* registryKeyPathNameBuffer = drakvuf_reg_keyhandle_path(this->drakvuf, this->trapInfo, targetRegistryKeyHandle);
    if (registryKeyPathNameBuffer == nullptr)
    {
        throw VmiException("Could not determine filename from file object handle", STATUS_UNDEFINED, targetRegistryKeyHandle);
    }
    CppStr8 registryKeyPathName(registryKeyPathNameBuffer);
    delete registryKeyPathNameBuffer;

    return registryKeyPathName;
}

CppStr8 EtwEventMonProcessor::vmiGetFilePathNameByHandle(IN const UINT64 targetFileHandle) THROWS(VmiException)
{
    /* Caller must free the returned string buffer */
    CHAR8* filePathNameBuffer = drakvuf_get_filename_from_handle(this->drakvuf, this->trapInfo, targetFileHandle);
    if (filePathNameBuffer == nullptr)
    {
        throw VmiException("Could not determine filename from file object handle", STATUS_UNDEFINED, targetFileHandle);
    }
    CppStr8 filePathName(filePathNameBuffer);
    delete filePathNameBuffer;

    return filePathName;
}



VirtAddr64 EtwEventMonProcessor::getFunctionCallReturnAddr() THROWS(VmiException)
{
    VmiStatus status;

    VirtAddr64 returnPointerAddr = this->trapInfo->regs->rsp;

    VirtAddr64 returnAddr = NULLADDR64;
    status = vmi_read_64_va(this->vmiLock, returnPointerAddr, SYSTEM_PROCESS, &returnAddr);
    if (status != VMI_SUCCESS || returnAddr == NULLADDR64)
    {
        throw VmiException("Could not read return address from stack.", status, returnPointerAddr);
    }

    return returnAddr;
}



VOID EtwEventMonProcessor::printMessage(IN const CppStr8& message)
{
    LOGF_DEBUG_FAST(VERBOSITY_1, HEAD | FLUSH, "%s\n", CONV_CPPSTR8_TO_CPPSTR(message).c_str());
}
VOID EtwEventMonProcessor::printMessage(IN const CppStr8& message, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] %s\n", CONV_CPPSTR8_TO_CPPSTR(message).c_str());
}

VOID EtwEventMonProcessor::printSignedNumber(IN const SINT64 value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  0x%" PRIX64 "  (SINT)\n", signedNumberToCppStr(value).c_str(), value);
}
VOID EtwEventMonProcessor::printSignedNumber(IN const SINT64 value, IN const CppStr8& description, MODIFY FILE* stream)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  0x%" PRIX64 "  (SINT)\n", signedNumberToCppStr(value).c_str(), value);
}
VOID EtwEventMonProcessor::printUnsignedNumber(IN const UINT64 value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  0x%" PRIX64 "  (UINT)\n", unsignedNumberToCppStr(value).c_str(), value);
}
VOID EtwEventMonProcessor::printUnsignedNumber(IN const UINT64 value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  0x%" PRIX64 "  (UINT)\n", unsignedNumberToCppStr(value).c_str(), value);
}
VOID EtwEventMonProcessor::printGUID(IN const GUID& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  (GUID)\n", guidToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printGUID(IN const GUID& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  (GUID)\n", guidToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printString8(IN const CppStr8& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  (STR8)\n", string8ToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printString8(IN const CppStr8& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  (STR8)\n", string8ToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printString16(IN const CppStr16& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  (STR16)\n", string16ToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printString16(IN const CppStr16& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  (STR16)\n", string16ToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printFlagField(IN const FLAG64 value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  0x%" PRIX64 "  (FLAGS)\n", flagFieldToCppStr(value).c_str(), value);
}
VOID EtwEventMonProcessor::printFlagField(IN const FLAG64 value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  0x%" PRIX64 "  (FLAGS)\n", flagFieldToCppStr(value).c_str(), value);
}

VOID EtwEventMonProcessor::printSignedNumberSet(IN const Set<SINT64>& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  (SINT_SET)\n", signedNumberSetToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printSignedNumberSet(IN const Set<SINT64>& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  (SINT_SET)\n", signedNumberSetToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printUnsignedNumberSet(IN const Set<UINT64>& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  (UINT_SET)\n", unsignedNumberSetToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printUnsignedNumberSet(IN const Set<UINT64>& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  (UINT_SET)\n", unsignedNumberSetToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printGUIDSet(IN const Set<GUID>& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  (GUID_SET)\n", guidSetToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printGUIDSet(IN const Set<GUID>& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  (GUID_SET)\n", guidSetToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printString8Set(IN const Set<CppStr8>& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  (STR8_SET)\n", string8SetToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printString8Set(IN const Set<CppStr8>& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  (STR8_SET)\n", string8SetToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printString16Set(IN const Set<CppStr16>& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "%s  (STR16_SET)\n", string16SetToCppStr(value).c_str());
}
VOID EtwEventMonProcessor::printString16Set(IN const Set<CppStr16>& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    fprintf(stream, "%s  (STR16_SET)\n", string16SetToCppStr(value).c_str());
}

VOID EtwEventMonProcessor::printBoolean(IN const UINT64& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    if (value > 0)
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "TRUE  (0x%" PRIX64 ")  (UINT Boolean)\n", value);
    else
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "FALSE  (0x%" PRIX64 ")  (UINT Boolean)\n", value);
}
VOID EtwEventMonProcessor::printBoolean(IN const UINT64& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    if (value > 0)
        fprintf(stream, "TRUE  (0x%" PRIX64 ")  (UINT Boolean)\n", value);
    else
        fprintf(stream, "FALSE  (0x%" PRIX64 ")  (UINT Boolean)\n", value);
}
VOID EtwEventMonProcessor::printLevel(IN const UINT64& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    if (value == 1)
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "CRITICAL  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else if (value == 2)
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "ERROR  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else if (value == 3)
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "WARNING  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else if (value == 4)
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "INFORMATION  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else if (value == 5)
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "VERBOSE  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "<unknown>  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
}
VOID EtwEventMonProcessor::printLevel(IN const UINT64& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    if (value == 1)
        fprintf(stream, "CRITICAL  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else if (value == 2)
        fprintf(stream, "ERROR  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else if (value == 3)
        fprintf(stream, "WARNING  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else if (value == 4)
        fprintf(stream, "INFORMATION  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else if (value == 5)
        fprintf(stream, "VERBOSE  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
    else
        fprintf(stream, "<unknown>  (0x%" PRIX64 ")  (UINT EventLevel)\n", value);
}
VOID EtwEventMonProcessor::printExtractionMethod(IN const UINT64& value, IN const CppStr8& description)
{
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "");

    if (!description.empty())
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    if (value == 0)
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "APPEND  (0x%" PRIX64 ")  (UINT ExtractionMethod)\n", value);
    else if (value == 1)
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "KM__ETW_WRITE_EX__64  (0x%" PRIX64 ")  (UINT ExtractionMethod)\n", value);
    else if (value == 2)
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "UM__ETWP_EVENT_WRITE_FULL__64  (0x%" PRIX64 ")  (UINT ExtractionMethod)\n", value);
    else
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND | FLUSH, "<unknown>  (0x%" PRIX64 ")  (UINT ExtractionMethod)\n", value);
}
VOID EtwEventMonProcessor::printExtractionMethod(IN const UINT64& value, IN const CppStr8& description, MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] ");

    if (!description.empty())
    {
        fprintf(stream, "%s:  ", CONV_CPPSTR8_TO_CPPSTR(description).c_str());
    }

    if (value == 0)
        fprintf(stream, "APPEND  (0x%" PRIX64 ")  (UINT ExtractionMethod)\n", value);
    else if (value == 1)
        fprintf(stream, "KM__ETW_WRITE_EX__64  (0x%" PRIX64 ")  (UINT ExtractionMethod)\n", value);
    else if (value == 2)
        fprintf(stream, "UM__ETWP_EVENT_WRITE_FULL__64  (0x%" PRIX64 ")  (UINT ExtractionMethod)\n", value);
    else
        fprintf(stream, "<unknown>  (0x%" PRIX64 ")  (UINT ExtractionMethod)\n", value);
}

VOID EtwEventMonProcessor::printEvent()
{
    LOG_DEBUG_FAST_OBJ(this->event, VERBOSITY_1);
}
VOID EtwEventMonProcessor::printEvent(MODIFY FILE* stream)
{
    this->event.print(stream);
}

VOID EtwEventMonProcessor::printState()
{
    LOG_DEBUG_FAST(VERBOSITY_1, NONE, "\n");
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "State: \n");
    LOG_DEBUG_FAST(VERBOSITY_1, NONE, "\n");

    COUNT8 count;

    if (!(this->signedNumbers.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "Signed Number Variables:\n");
    count = 0;
    for (SINT64 var : this->signedNumbers)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  0x%" PRIX64 "  (SINT)\n", signedNumberToCppStr(var).c_str(), var);
        count++;
    }

    if (!(this->signedNumbersSets.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "Signed Number Set Variables:\n");
    count = 0;
    for (Set<SINT64>& var : this->signedNumbersSets)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE,  "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  (SINT_SET)\n", signedNumberSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->unsignedNumbers.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "Unsigned Number Variables:\n");
    count = 0;
    for (UINT64 var : this->unsignedNumbers)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  0x%" PRIX64 "  (UINT)\n", unsignedNumberToCppStr(var).c_str(), var);
        count++;
    }

    if (!(this->unsignedNumbersSets.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "Unsigned Number Set Variables:\n");
    count = 0;
    for (const Set<UINT64>& var : this->unsignedNumbersSets)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  (UINT_SET)\n", unsignedNumberSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->guids.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "GUID Variables:\n");
    count = 0;
    for (const GUID& var : this->guids)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  (GUID)\n", guidToCppStr(var).c_str());
        count++;
    }

    if (!(this->guidsSets.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "GUID Set Variables:\n");
    count = 0;
    for (const Set<GUID>& var : this->guidsSets)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  (GUID_SET)\n", guidSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings8.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "String8 Variables:\n");
    count = 0;
    for (const CppStr8& var : this->strings8)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  (STR8)\n", string8ToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings8Sets.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "String8 Set Variables:\n");
    count = 0;
    for (const Set<CppStr8>& var : this->strings8Sets)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  (STR8_SET)\n", string8SetToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings16.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "String16 Variables:\n");
    count = 0;
    for (const CppStr16& var : this->strings16)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  (STR16)\n", string16ToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings16Sets.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "String16 Set Variables:\n");
    count = 0;
    for (const Set<CppStr16>& var : this->strings16Sets)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  (STR16_SET)\n", string16SetToCppStr(var).c_str());
        count++;
    }

    if (!(this->flagFields.empty()))
        LOG_DEBUG_FAST(VERBOSITY_1, NONE, "Flag Field Variables:\n");
    count = 0;
    for (FLAG64 var : this->flagFields)
    {
        LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d:  ", count);
        LOGF_DEBUG_FAST(VERBOSITY_1, APPEND, "%s  0x%" PRIX64 "  (FLAGS)\n", flagFieldToCppStr(var).c_str(), var);
        count++;
    }

    LOG_DEBUG_FAST(VERBOSITY_1, NONE, "\n");
    LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "Instruction Index: %d \n", this->programCounter);

    LOG_DEBUG_FAST(VERBOSITY_1, NONE, "\n");
    LOG_DEBUG_FAST_OBJ_EX(this->event, VERBOSITY_1, OUTPUT_TXT, true);

    LOG_DEBUG_FAST(VERBOSITY_1, FLUSH, "\n");
}
VOID EtwEventMonProcessor::printState(MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] \n");

    fprintf(stream, "\n");
    fprintf(stream, "State: \n\n");

    COUNT8 count;

    if (!(this->signedNumbers.empty()))
        fprintf(stream, "Signed Number Variables:\n");
    count = 0;
    for (SINT64 var : this->signedNumbers)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  0x%" PRIX64 "  (SINT)\n", signedNumberToCppStr(var).c_str(), var);
        count++;
    }

    if (!(this->signedNumbersSets.empty()))
        fprintf(stream, "Signed Number Set Variables:\n");
    count = 0;
    for (Set<SINT64>& var : this->signedNumbersSets)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  (SINT_SET)\n", signedNumberSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->unsignedNumbers.empty()))
        fprintf(stream, "Unsigned Number Variables:\n");
    count = 0;
    for (UINT64 var : this->unsignedNumbers)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  0x%" PRIX64 "  (UINT)\n", unsignedNumberToCppStr(var).c_str(), var);
        count++;
    }

    if (!(this->unsignedNumbersSets.empty()))
        fprintf(stream, "Unsigned Number Set Variables:\n");
    count = 0;
    for (const Set<UINT64>& var : this->unsignedNumbersSets)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  (UINT_SET)\n", unsignedNumberSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->guids.empty()))
        fprintf(stream, "GUID Variables:\n");
    count = 0;
    for (const GUID& var : this->guids)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  (GUID)\n", guidToCppStr(var).c_str());
        count++;
    }

    if (!(this->guidsSets.empty()))
        fprintf(stream, "GUID Set Variables:\n");
    count = 0;
    for (const Set<GUID>& var : this->guidsSets)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  (GUID_SET)\n", guidSetToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings8.empty()))
        fprintf(stream, "String8 Variables:\n");
    count = 0;
    for (const CppStr8& var : this->strings8)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  (STR8)\n", string8ToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings8Sets.empty()))
        fprintf(stream, "String8 Set Variables:\n");
    count = 0;
    for (const Set<CppStr8>& var : this->strings8Sets)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  (STR8_SET)\n", string8SetToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings16.empty()))
        fprintf(stream, "String16 Variables:\n");
    count = 0;
    for (const CppStr16& var : this->strings16)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  (STR16)\n", string16ToCppStr(var).c_str());
        count++;
    }

    if (!(this->strings16Sets.empty()))
    fprintf(stream, "String16 Set Variables:\n");
    count = 0;
    for (const Set<CppStr16>& var : this->strings16Sets)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  (STR16_SET)\n", string16SetToCppStr(var).c_str());
        count++;
    }

    if (!(this->flagFields.empty()))
        fprintf(stream, "Flag Field Variables:\n");
    count = 0;
    for (FLAG64 var : this->flagFields)
    {
        fprintf(stream, "   %03d:  ", count);
        fprintf(stream, "%s  0x%" PRIX64 "  (FLAGS)\n", flagFieldToCppStr(var).c_str(), var);
        count++;
    }

    fprintf(stream, "\n");
    fprintf(stream, "Instruction Index: %d \n", this->programCounter);

    fprintf(stream, "\n");
    this->event.print(stream, OUTPUT_TXT, true);

    fprintf(stream, "\n");
}
VOID EtwEventMonProcessor::printProgram()
{
    LOG_DEBUG_FAST(VERBOSITY_1, NONE, "\n");
    LOG_DEBUG_FAST(VERBOSITY_1, HEAD, "Program: \n");
    LOG_DEBUG_FAST(VERBOSITY_1, NONE, "\n");

    COUNT8 count = 0;
    for (const EtwEventMonInstruction& instruction : this->program)
    {
        if (count == this->initCodeStartIndex)
        {
            LOG_DEBUG_FAST(VERBOSITY_1, NONE, "   .init:\n");
        }
        if (count == this->extractionCodeStartIndex)
        {
            LOG_DEBUG_FAST(VERBOSITY_1, NONE, "   .on_event:\n");
        }
        if (count == this->programCounter)
        {
            LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "-> %03d  %s\n", count, instruction.toCppStr().c_str());
        }
        else
        {
            LOGF_DEBUG_FAST(VERBOSITY_1, NONE, "   %03d  %s\n", count, instruction.toCppStr().c_str());
        }
        count++;
    }

    LOG_DEBUG_FAST(VERBOSITY_1, FLUSH, "\n");
}
VOID EtwEventMonProcessor::printProgram(MODIFY FILE* stream)
{
    fprintf(stream, "[EtwEventMon] \n");

    fprintf(stream, "\n");
    fprintf(stream, "Program: \n");

    COUNT8 count = 0;
    for (const EtwEventMonInstruction& instruction : this->program)
    {
        if (count == this->initCodeStartIndex)
        {
            fprintf(stream, "   .init:\n");
        }
        if (count == this->extractionCodeStartIndex)
        {
            fprintf(stream, "   .on_event:\n");
        }
        if (count == this->programCounter)
        {
            fprintf(stream, "-> %03d  ", count);
        }
        else
        {
            fprintf(stream, "   %03d  ", count);
        }
        instruction.print(stream);
        count++;
    }

    fprintf(stream, "\n");
}

VOID EtwEventMonProcessor::printAllProviderClasses()
{
    LOG_DEBUG_FAST_OBJ_PTR(this->providerClassManager, VERBOSITY_1);
}
VOID EtwEventMonProcessor::printAllProviderClasses(MODIFY FILE* stream)
{
    this->providerClassManager->print(stream, 0);
}
VOID EtwEventMonProcessor::printProviderClass(IN const EtwProviderClass* providerClass)
{
    LOG_DEBUG_FAST_OBJ_PTR(providerClass, VERBOSITY_1);
}
VOID EtwEventMonProcessor::printProviderClass(IN const EtwProviderClass* providerClass, MODIFY FILE* stream)
{
    providerClass->print(stream, 0);
}

