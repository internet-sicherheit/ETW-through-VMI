
#pragma once

#include <windows.h>
#include <evntprov.h>
#include <evntrace.h>
#include <winmeta.h>
#include <exception>

#include "logger.h"


#define THROWS(EXCEPTION)


#define OPCODE_START 1
#define OPCODE_END   2

#define TASK_WORKLOAD      1
#define TASK_WORKLOAD_STEP 2
#define TASK_ACTION        3

#define KEYWORD_WORKLOAD      0x1
#define KEYWORD_WORKLOAD_STEP 0x2
#define KEYWORD_ACTION        0x4


// ETWStim  {C9C3587D-6B1A-4B37-A48C-A8F3C4BD4031}
static const GUID PROVIDER_GUID = { 0xC9C3587D, 0x6B1A, 0x4B37, {0xA4, 0x8C, 0xA8, 0xF3, 0xC4, 0xBD, 0x40, 0x31} };


class EtwProvider
{
private:
	REGHANDLE registrationHandle;
	BOOL      logEvents;

public:
	EtwProvider() THROWS(std::exception)
	{
		this->logEvents = false;

		this->registrationHandle = 0;
		this->registerProvider() THROWS(std::exception);
	}

	~EtwProvider() THROWS(std::exception)
	{
		if (this->registrationHandle != 0)
		{
			this->unregisterProvider() THROWS(std::exception);
		}
	}

private:
	VOID registerProvider() THROWS(std::exception)
	{
		ULONG status = EXIT_FAILURE;

		status = EventRegister(&PROVIDER_GUID, NULL, NULL, &(this->registrationHandle));
		if (status != ERROR_SUCCESS)
		{
			throw std::exception("ETW Error: Could register ETW provider.\n"
			                     "           Make sure that the ETW Provider Class\n"
				                 "           ETWStim {C9C3587D-6B1A-4B37-A48C-A8F3C4BD4031}\n"
				                 "           is already installed.");
		}
	}

	VOID unregisterProvider() THROWS(std::exception)
	{
		ULONG status = EXIT_FAILURE;

		status = EventUnregister(this->registrationHandle);
		if (status != ERROR_SUCCESS)
		{
			throw std::exception("ETW Error: Could not unregister ETW provider.");
		}
	}

public:
	VOID setWetherEventsShouldBeLogged(BOOL logEvents)
	{
		this->logEvents = logEvents;
	}

	VOID signalWorkloadStart(UINT32 workloadCycle, CONST WCHAR* workloadDescription) THROWS(std::exception)
	{
		ULONG status = EXIT_FAILURE;

		EVENT_DESCRIPTOR eventDescriptor;
		ZeroMemory(&eventDescriptor, sizeof(eventDescriptor));
		eventDescriptor.Id      = 11;
		eventDescriptor.Version = 1;
		eventDescriptor.Channel = 0;
		eventDescriptor.Level   = 4;
		eventDescriptor.Opcode  = OPCODE_START;
		eventDescriptor.Task    = TASK_WORKLOAD;
		eventDescriptor.Keyword = KEYWORD_WORKLOAD;

		// <data name="TimestampUTC"        inType="win:FILETIME"      />
		// <data name="WorkloadCycle"       inType="win:UInt16"        />
		// <data name="WorkloadDescription" inType="win:UnicodeString" />

		EVENT_DATA_DESCRIPTOR payloadDescriptors[3];

		EventDataDescCreate(&payloadDescriptors[1], &workloadCycle,      sizeof(UINT16));
		EventDataDescCreate(&payloadDescriptors[2], workloadDescription, (ULONG) (wcslen(workloadDescription) + 1) * sizeof(WCHAR));

		UINT64 timestamp = 0;
		GetSystemTimePreciseAsFileTime((FILETIME*) &timestamp);
		EventDataDescCreate(&payloadDescriptors[0], &timestamp, sizeof(UINT64));

		status = EventWrite(this->registrationHandle, &eventDescriptor, 3, &payloadDescriptors[0]);
		if (status != ERROR_SUCCESS)
		{
			throw std::exception("ETW Error: Could not signal WorkloadStart.");
		}

		if (this->logEvents)
		{
			UINT64 timestamp2 = 0;
			GetSystemTimePreciseAsFileTime((FILETIME*)&timestamp2);

			UINT64 timestampBefore = timestamp;
			UINT64 timestampAfter = timestamp2;
			WCHAR  timestampBeforeStr[31];
			WCHAR  timestampAfterStr[31];

			adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
							 timestampAfter, timestampAfterStr, sizeof(timestampAfterStr))
							 THROWS(std::exception);

			eventLogger.log(
				L"{"
					L"\"Index\": %d, "
					L"\"PID\": %u, "
					L"\"TID\": %u, "
					L"\"TimeWindow\": {"
						L"\"From\": \"%ls\", "
						L"\"To\": \"%ls\""
					L"}, "
					L"\"ActionIndex\": null, "
					L"\"ActionType\": null, "
					L"\"ProviderClassGUID\": \"c9c3587d-6b1a-4b37-a48c-a8f3c4bd4031\", "
					L"\"ProviderClassName\": \"ETWStim\", "
					L"\"EventTypeID\": 11, "
					L"\"EventTypeName\": \"WorkloadStart\", "
					L"\"Optional\": false, "
					L"\"Payload\": {"
						L"\"TimestampUTC\": %lu, "
						L"\"WorkloadCycle\": %u, "
						L"\"WorkloadDescription\": \"%ls\""
					L"}"
				L"}",
				getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
				timestamp, workloadCycle, workloadDescription)
				THROWS(std::exception);
		}
	}

	VOID signalWorkloadEnd(UINT32 workloadCycle, CONST WCHAR* workloadDescription) THROWS(std::exception)
	{
		ULONG status = EXIT_FAILURE;

		EVENT_DESCRIPTOR eventDescriptor;
		ZeroMemory(&eventDescriptor, sizeof(eventDescriptor));
		eventDescriptor.Id      = 12;
		eventDescriptor.Version = 1;
		eventDescriptor.Channel = 0;
		eventDescriptor.Level   = 4;
		eventDescriptor.Opcode  = OPCODE_END;
		eventDescriptor.Task    = TASK_WORKLOAD;
		eventDescriptor.Keyword = KEYWORD_WORKLOAD;

		// <data name="TimestampUTC"        inType="win:FILETIME"      />
		// <data name="WorkloadCycle"       inType="win:UInt16"        />
		// <data name="WorkloadDescription" inType="win:UnicodeString" />

		EVENT_DATA_DESCRIPTOR payloadDescriptors[3];

		EventDataDescCreate(&payloadDescriptors[1], &workloadCycle,      sizeof(UINT16));
		EventDataDescCreate(&payloadDescriptors[2], workloadDescription, (ULONG) (wcslen(workloadDescription) + 1) * sizeof(WCHAR));

		UINT64 timestamp = 0;
		GetSystemTimePreciseAsFileTime((FILETIME*) &timestamp);
		EventDataDescCreate(&payloadDescriptors[0], &timestamp, sizeof(UINT64));

		status = EventWrite(this->registrationHandle, &eventDescriptor, 3, &payloadDescriptors[0]);
		if (status != ERROR_SUCCESS)
		{
			throw std::exception("ETW Error: Could not signal WorkloadEnd.");
		}

		if (this->logEvents)
		{
			UINT64 timestamp2 = 0;
			GetSystemTimePreciseAsFileTime((FILETIME*)&timestamp2);

			UINT64 timestampBefore = timestamp;
			UINT64 timestampAfter = timestamp2;
			WCHAR  timestampBeforeStr[31];
			WCHAR  timestampAfterStr[31];

			adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
							 timestampAfter, timestampAfterStr, sizeof(timestampAfterStr))
							 THROWS(std::exception);

			eventLogger.log(
				L"{"
					L"\"Index\": %d, "
					L"\"PID\": %u, "
					L"\"TID\": %u, "
					L"\"TimeWindow\": {"
						L"\"From\": \"%ls\", "
						L"\"To\": \"%ls\""
					L"}, "
					L"\"ActionIndex\": null, "
					L"\"ActionType\": null, "
					L"\"ProviderClassGUID\": \"c9c3587d-6b1a-4b37-a48c-a8f3c4bd4031\", "
					L"\"ProviderClassName\": \"ETWStim\", "
					L"\"EventTypeID\": 12, "
					L"\"EventTypeName\": \"WorkloadEnd\", "
					L"\"Optional\": false, "
					L"\"Payload\": {"
						L"\"TimestampUTC\": %lu, "
						L"\"WorkloadCycle\": %u, "
						L"\"WorkloadDescription\": \"%ls\""
					L"}"
				L"}",
				getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
				timestamp, workloadCycle, workloadDescription)
				THROWS(std::exception);
		}
	}

	VOID signalWorkloadStepStart(CONST WCHAR* workloadStepDescription) THROWS(std::exception)
	{
		ULONG status = EXIT_FAILURE;

		EVENT_DESCRIPTOR eventDescriptor;
		ZeroMemory(&eventDescriptor, sizeof(eventDescriptor));
		eventDescriptor.Id      = 21;
		eventDescriptor.Version = 1;
		eventDescriptor.Channel = 0;
		eventDescriptor.Level   = 4;
		eventDescriptor.Opcode  = OPCODE_START;
		eventDescriptor.Task    = TASK_WORKLOAD_STEP;
		eventDescriptor.Keyword = KEYWORD_WORKLOAD_STEP;

		// <data name="TimestampUTC"            inType="win:FILETIME"      />
		// <data name="WorkloadDescriptionStep" inType="win:UnicodeString" />

		EVENT_DATA_DESCRIPTOR payloadDescriptors[2];

		EventDataDescCreate(&payloadDescriptors[1], workloadStepDescription, (ULONG) (wcslen(workloadStepDescription) + 1) * sizeof(WCHAR));

		UINT64 timestamp = 0;
		GetSystemTimePreciseAsFileTime((FILETIME*) &timestamp);
		EventDataDescCreate(&payloadDescriptors[0], &timestamp, sizeof(UINT64));

		status = EventWrite(this->registrationHandle, &eventDescriptor, 2, &payloadDescriptors[0]);
		if (status != ERROR_SUCCESS)
		{
			throw std::exception("ETW Error: Could not signal WorkloadStepStart.");
		}

		if (this->logEvents)
		{
			UINT64 timestamp2 = 0;
			GetSystemTimePreciseAsFileTime((FILETIME*)&timestamp2);

			UINT64 timestampBefore = timestamp;
			UINT64 timestampAfter = timestamp2;
			WCHAR  timestampBeforeStr[31];
			WCHAR  timestampAfterStr[31];

			adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
							 timestampAfter, timestampAfterStr, sizeof(timestampAfterStr))
							 THROWS(std::exception);

			eventLogger.log(
				L"{"
					L"\"Index\": %d, "
					L"\"PID\": %u, "
					L"\"TID\": %u, "
					L"\"TimeWindow\": {"
						L"\"From\": \"%ls\", "
						L"\"To\": \"%ls\""
					L"}, "
					L"\"ActionIndex\": null, "
					L"\"ActionType\": null, "
					L"\"ProviderClassGUID\": \"c9c3587d-6b1a-4b37-a48c-a8f3c4bd4031\", "
					L"\"ProviderClassName\": \"ETWStim\", "
					L"\"EventTypeID\": 21, "
					L"\"EventTypeName\": \"WorkloadStepStart\", "
					L"\"Optional\": false, "
					L"\"Payload\": {"
						L"\"TimestampUTC\": %lu, "
						L"\"WorkloadStepDescription\": \"%ls\""
					L"}"
				L"}",
				getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
				timestamp, workloadStepDescription)
				THROWS(std::exception);
		}
	}

	VOID signalWorkloadStepEnd(CONST WCHAR* workloadStepDescription) THROWS(std::exception)
	{
		ULONG status = EXIT_FAILURE;

		EVENT_DESCRIPTOR eventDescriptor;
		ZeroMemory(&eventDescriptor, sizeof(eventDescriptor));
		eventDescriptor.Id      = 22;
		eventDescriptor.Version = 1;
		eventDescriptor.Channel = 0;
		eventDescriptor.Level   = 4;
		eventDescriptor.Opcode  = OPCODE_END;
		eventDescriptor.Task    = TASK_WORKLOAD_STEP;
		eventDescriptor.Keyword = KEYWORD_WORKLOAD_STEP;

		// <data name="TimestampUTC"            inType="win:FILETIME"      />
		// <data name="WorkloadStepDescription" inType="win:UnicodeString" />

		EVENT_DATA_DESCRIPTOR payloadDescriptors[2];

		EventDataDescCreate(&payloadDescriptors[1], workloadStepDescription, (ULONG) (wcslen(workloadStepDescription) + 1) * sizeof(WCHAR));

		UINT64 timestamp = 0;
		GetSystemTimePreciseAsFileTime((FILETIME*) &timestamp);
		EventDataDescCreate(&payloadDescriptors[0], &timestamp, sizeof(UINT64));

		status = EventWrite(this->registrationHandle, &eventDescriptor, 2, &payloadDescriptors[0]);
		if (status != ERROR_SUCCESS)
		{
			throw std::exception("ETW Error: Could not signal WorkloadStepEnd.");
		}

		if (this->logEvents)
		{
			UINT64 timestamp2 = 0;
			GetSystemTimePreciseAsFileTime((FILETIME*)&timestamp2);

			UINT64 timestampBefore = timestamp;
			UINT64 timestampAfter = timestamp2;
			WCHAR  timestampBeforeStr[31];
			WCHAR  timestampAfterStr[31];

			adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
							 timestampAfter, timestampAfterStr, sizeof(timestampAfterStr))
							 THROWS(std::exception);

			eventLogger.log(
				L"{"
					L"\"Index\": %d, "
					L"\"PID\": %u, "
					L"\"TID\": %u, "
					L"\"TimeWindow\": {"
						L"\"From\": \"%ls\", "
						L"\"To\": \"%ls\""
					L"}, "
					L"\"ActionIndex\": null, "
					L"\"ActionType\": null, "
					L"\"ProviderClassGUID\": \"c9c3587d-6b1a-4b37-a48c-a8f3c4bd4031\", "
					L"\"ProviderClassName\": \"ETWStim\", "
					L"\"EventTypeID\": 22, "
					L"\"EventTypeName\": \"WorkloadStepEnd\", "
					L"\"Optional\": false, "
					L"\"Payload\": {"
						L"\"TimestampUTC\": %lu, "
						L"\"WorkloadStepDescription\": \"%ls\""
					L"}"
				L"}",
				getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
				timestamp, workloadStepDescription)
				THROWS(std::exception);
		}
	}

	VOID signalActionStart(UINT32 actionIndex, CONST WCHAR* actionTypeName, CONST WCHAR* actionDescription,
		                   CONST WCHAR* attribute1Name = L"", CONST WCHAR* attribute1Value = L"",
		                   CONST WCHAR* attribute2Name = L"", CONST WCHAR* attribute2Value = L"",
		                   CONST WCHAR* attribute3Name = L"", CONST WCHAR* attribute3Value = L"")
		                   THROWS(std::exception)
	{
		ULONG status = EXIT_FAILURE;

		EVENT_DESCRIPTOR eventDescriptor;
		ZeroMemory(&eventDescriptor, sizeof(eventDescriptor));
		eventDescriptor.Id      = 31;
		eventDescriptor.Version = 1;
		eventDescriptor.Channel = 0;
		eventDescriptor.Level   = 4;
		eventDescriptor.Opcode  = OPCODE_START;
		eventDescriptor.Task    = TASK_ACTION;
		eventDescriptor.Keyword = KEYWORD_ACTION;

		// <data name="TimestampUTC"          inType="win:FILETIME"      />
		// <data name="ActionIndex"           inType="win:UInt32"        />
		// <data name="ActionTypeName"        inType="win:UnicodeString" />
		// <data name="ActionDescription"     inType="win:UnicodeString" />
		// <data name="ActionAttribute1Name"  inType="win:UnicodeString" />
		// <data name="ActionAttribute1Value" inType="win:UnicodeString" />
		// <data name="ActionAttribute2Name"  inType="win:UnicodeString" />
		// <data name="ActionAttribute2Value" inType="win:UnicodeString" />
		// <data name="ActionAttribute3Name"  inType="win:UnicodeString" />
		// <data name="ActionAttribute3Value" inType="win:UnicodeString" />

		EVENT_DATA_DESCRIPTOR payloadDescriptors[10];

		EventDataDescCreate(&payloadDescriptors[1], &actionIndex,      sizeof(UINT32));
		EventDataDescCreate(&payloadDescriptors[2], actionTypeName,    (ULONG) (wcslen(actionTypeName)    + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[3], actionDescription, (ULONG) (wcslen(actionDescription) + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[4], attribute1Name,    (ULONG) (wcslen(attribute1Name)    + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[5], attribute1Value,   (ULONG) (wcslen(attribute1Value)   + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[6], attribute2Name,    (ULONG) (wcslen(attribute2Name)    + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[7], attribute2Value,   (ULONG) (wcslen(attribute2Value)   + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[8], attribute3Name,    (ULONG) (wcslen(attribute3Name)    + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[9], attribute3Value,   (ULONG) (wcslen(attribute3Value)   + 1) * sizeof(WCHAR));

		UINT64 timestamp = 0;
		GetSystemTimePreciseAsFileTime((FILETIME*) &timestamp);
		EventDataDescCreate(&payloadDescriptors[0], &timestamp, sizeof(UINT64));

		status = EventWrite(this->registrationHandle, &eventDescriptor, 10, &payloadDescriptors[0]);
		if (status != ERROR_SUCCESS)
		{
			throw std::exception("ETW Error: Could not signal ActionStart.");
		}

		if (this->logEvents)
		{
			UINT64 timestamp2 = 0;
			GetSystemTimePreciseAsFileTime((FILETIME*)&timestamp2);

			UINT64 timestampBefore = timestamp;
			UINT64 timestampAfter = timestamp2;
			WCHAR  timestampBeforeStr[31];
			WCHAR  timestampAfterStr[31];

			adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
							 timestampAfter, timestampAfterStr, sizeof(timestampAfterStr))
							 THROWS(std::exception);

			WCHAR* attribute1ValueEscaped = (WCHAR*) alloca((getEscapedStringLength(attribute1Value) + 1) * sizeof(WCHAR));
			getEscapedString(attribute1Value, attribute1ValueEscaped);

			WCHAR* attribute2ValueEscaped = (WCHAR*) alloca((getEscapedStringLength(attribute2Value) + 1) * sizeof(WCHAR));
			getEscapedString(attribute2Value, attribute2ValueEscaped);

			WCHAR* attribute3ValueEscaped = (WCHAR*) alloca((getEscapedStringLength(attribute3Value) + 1) * sizeof(WCHAR));
			getEscapedString(attribute3Value, attribute3ValueEscaped);

			eventLogger.log(
				L"{"
					L"\"Index\": %d, "
					L"\"PID\": %u, "
					L"\"TID\": %u, "
					L"\"TimeWindow\": {"
						L"\"From\": \"%ls\", "
						L"\"To\": \"%ls\""
					L"}, "
					L"\"ActionIndex\": %u, "
					L"\"ActionType\": \"%ls\", "
					L"\"ProviderClassGUID\": \"c9c3587d-6b1a-4b37-a48c-a8f3c4bd4031\", "
					L"\"ProviderClassName\": \"ETWStim\", "
					L"\"EventTypeID\": 31, "
					L"\"EventTypeName\": \"ActionStart\", "
					L"\"Optional\": false, "
					L"\"Payload\": {"
						L"\"TimestampUTC\": %lu, "
						L"\"ActionIndex\": %u, "
						L"\"ActionTypeName\": \"%ls\", "
						L"\"ActionDescription\": \"%ls\", "
						L"\"ActionAttribute1Name\": \"%ls\", "
						L"\"ActionAttribute1Value\": \"%ls\", "
						L"\"ActionAttribute2Name\": \"%ls\", "
						L"\"ActionAttribute2Value\": \"%ls\", "
						L"\"ActionAttribute3Name\": \"%ls\", "
						L"\"ActionAttribute3Value\": \"%ls\""
					L"}"
				L"}",
				getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
				actionIndex, actionTypeName,
				timestamp, actionIndex, actionTypeName, actionDescription,
				attribute1Name, attribute1ValueEscaped, attribute2Name, attribute2ValueEscaped, attribute3Name, attribute3ValueEscaped)
				THROWS(std::exception);
		}
	}

	VOID signalActionEnd(UINT32 actionIndex, CONST WCHAR* actionTypeName, CONST WCHAR* actionDescription,
		                 CONST WCHAR* attribute1Name = L"", CONST WCHAR* attribute1Value = L"",
		                 CONST WCHAR* attribute2Name = L"", CONST WCHAR* attribute2Value = L"",
		                 CONST WCHAR* attribute3Name = L"", CONST WCHAR* attribute3Value = L"")
		                 THROWS(std::exception)
	{
		ULONG status = EXIT_FAILURE;

		EVENT_DESCRIPTOR eventDescriptor;
		ZeroMemory(&eventDescriptor, sizeof(eventDescriptor));
		eventDescriptor.Id      = 32;
		eventDescriptor.Version = 1;
		eventDescriptor.Channel = 0;
		eventDescriptor.Level   = 4;
		eventDescriptor.Opcode  = OPCODE_END;
		eventDescriptor.Task    = TASK_ACTION;
		eventDescriptor.Keyword = KEYWORD_ACTION;

		// <data name="TimestampUTC"          inType="win:FILETIME"      />
		// <data name="ActionIndex"           inType="win:UInt32"        />
		// <data name="ActionTypeName"        inType="win:UnicodeString" />
		// <data name="ActionDescription"     inType="win:UnicodeString" />
		// <data name="ActionAttribute1Name"  inType="win:UnicodeString" />
		// <data name="ActionAttribute1Value" inType="win:UnicodeString" />
		// <data name="ActionAttribute2Name"  inType="win:UnicodeString" />
		// <data name="ActionAttribute2Value" inType="win:UnicodeString" />
		// <data name="ActionAttribute3Name"  inType="win:UnicodeString" />
		// <data name="ActionAttribute3Value" inType="win:UnicodeString" />

		EVENT_DATA_DESCRIPTOR payloadDescriptors[10];

		EventDataDescCreate(&payloadDescriptors[1], &actionIndex,      sizeof(UINT32));
		EventDataDescCreate(&payloadDescriptors[2], actionTypeName,    (ULONG) (wcslen(actionTypeName)    + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[3], actionDescription, (ULONG) (wcslen(actionDescription) + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[4], attribute1Name,    (ULONG) (wcslen(attribute1Name)    + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[5], attribute1Value,   (ULONG) (wcslen(attribute1Value)   + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[6], attribute2Name,    (ULONG) (wcslen(attribute2Name)    + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[7], attribute2Value,   (ULONG) (wcslen(attribute2Value)   + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[8], attribute3Name,    (ULONG) (wcslen(attribute3Name)    + 1) * sizeof(WCHAR));
		EventDataDescCreate(&payloadDescriptors[9], attribute3Value,   (ULONG) (wcslen(attribute3Value)   + 1) * sizeof(WCHAR));

		UINT64 timestamp = 0;
		GetSystemTimePreciseAsFileTime((FILETIME*) &timestamp);
		EventDataDescCreate(&payloadDescriptors[0], &timestamp, sizeof(UINT64));

		status = EventWrite(this->registrationHandle, &eventDescriptor, 10, &payloadDescriptors[0]);
		if (status != ERROR_SUCCESS)
		{
			throw std::exception("ETW Error: Could not signal ActionEnd.");
		}

		if (this->logEvents)
		{
			UINT64 timestamp2 = 0;
			GetSystemTimePreciseAsFileTime((FILETIME*) &timestamp2);

			UINT64 timestampBefore = timestamp;
			UINT64 timestampAfter  = timestamp2;
			WCHAR  timestampBeforeStr[31];
			WCHAR  timestampAfterStr[31];

			adjustTimeFormat(timestampBefore, timestampBeforeStr, sizeof(timestampBeforeStr),
							 timestampAfter, timestampAfterStr, sizeof(timestampAfterStr))
							 THROWS(std::exception);

			WCHAR* attribute1ValueEscaped = (WCHAR*) alloca((getEscapedStringLength(attribute1Value) + 1) * sizeof(WCHAR));
			getEscapedString(attribute1Value, attribute1ValueEscaped);

			WCHAR* attribute2ValueEscaped = (WCHAR*) alloca((getEscapedStringLength(attribute2Value) + 1) * sizeof(WCHAR));
			getEscapedString(attribute2Value, attribute2ValueEscaped);

			WCHAR* attribute3ValueEscaped = (WCHAR*) alloca((getEscapedStringLength(attribute3Value) + 1) * sizeof(WCHAR));
			getEscapedString(attribute3Value, attribute3ValueEscaped);

			eventLogger.log(
				L"{"
					L"\"Index\": %d, "
					L"\"PID\": %u, "
					L"\"TID\": %u, "
					L"\"TimeWindow\": {"
						L"\"From\": \"%ls\", "
						L"\"To\": \"%ls\""
					L"}, "
					L"\"ActionIndex\": %u, "
					L"\"ActionType\": \"%ls\", "
					L"\"ProviderClassGUID\": \"c9c3587d-6b1a-4b37-a48c-a8f3c4bd4031\", "
					L"\"ProviderClassName\": \"ETWStim\", "
					L"\"EventTypeID\": 32, "
					L"\"EventTypeName\": \"ActionEnd\", "
					L"\"Optional\": false, "
					L"\"Payload\": {"
						L"\"TimestampUTC\": %lu, "
						L"\"ActionIndex\": %u, "
						L"\"ActionTypeName\": \"%ls\", "
						L"\"ActionDescription\": \"%ls\", "
						L"\"ActionAttribute1Name\": \"%ls\", "
						L"\"ActionAttribute1Value\": \"%ls\", "
						L"\"ActionAttribute2Name\": \"%ls\", "
						L"\"ActionAttribute2Value\": \"%ls\", "
						L"\"ActionAttribute3Name\": \"%ls\", "
						L"\"ActionAttribute3Value\": \"%ls\""
					L"}"
				L"}",
				getNextEventLogIndex(), GetCurrentProcessId(), GetCurrentThreadId(), timestampBeforeStr, timestampAfterStr,
				actionIndex, actionTypeName,
				timestamp, actionIndex, actionTypeName, actionDescription,
				attribute1Name, attribute1ValueEscaped, attribute2Name, attribute2ValueEscaped, attribute3Name, attribute3ValueEscaped)
				THROWS(std::exception);
		}
	}
};


extern EtwProvider etwProvider;

