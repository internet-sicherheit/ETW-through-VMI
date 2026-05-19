
# ETW Event Monitor (EtwEventMon)

## CLI

```
--etw-configfile <filename>
                                   Optional path name of the config file
--etw-logfile    <filename>
                                   Optional path name of an additional log file
--etw-binfile    <filename>
                                   Optional path name of a file or IPC ressource where binary extracted ETW events (XED2)
                                   will be written into
--etw-out-verbose [<level>]
                                   Enables debug output and sets the verbosity level if it is given (optional)
                                   for printing into stdout.
                                      level 0: no output (same as without --etw-out-verbose)
                                      level 1: only prints from config script
                                      level 2: debug prints verbosity level 1
                                      level 3: debug prints verbosity level 2
                                      level 4: debug prints verbosity level 3 (default)
                                   (-v --verbose is same like --etw-out-verbose 4)
                                   (exceptions are always printed)       
--etw-log-verbose [<level>]
                                   Enables debug output and sets the verbosity level if it is given (optional)
                                   for printing into the optional additional log file.
                                      level 0: no output (same as without --etw-log-verbose)
                                      level 1: only prints from config script
                                      level 2: debug prints verbosity level 1
                                      level 3: debug prints verbosity level 2
                                      level 4: debug prints verbosity level 3 (default)
                                   (exceptions are always printed)       
--etw-out-auto-flush
                                   No buffering for printing into stdout/stderr (auto flush)
--etw-log-auto-flush
                                   No buffering for printing into the optional additional log file (auto flush)
--etw-out-suppress-results
                                   Suppresses the writing of extracted ETW events (results) in textual/JSON representation
                                   into stdout/stderr.
--etw-log-suppress-results
                                   Suppresses the writing of writing extracted ETW events (results) in textual/JSON representation
                                   into the optional additional log file.
--etw-print-unused-fields
                                   Forces printing all fields (also the undetermined/unused) of ETW event header in textual/JSON 
                                   representation.
--etw-no-buffer
                                   No buffering on writing binary event data (XED2) (auto flush)
--etw-insert-host-generated-event-number
                                   To assign VMI extracted ETW events with in-VM recorded corresponding ones,
                                   the host generated event number "writtenEventCount" can be inserted into the
                                   "ActivityID"-field of the event meta data you can find in the ETL file recorded
                                   inside the VM.
                                   Regular ActivityID is a 128 bit GUID, but we use the 128 bit space in a different way.
                                   The 64 higher bits are used for the writtenEventCount value.
                                   The 64 lower bits are used for an IDENTIFICATION_PREFIX which is set to 0x5349537245707948.
                                   Ihis IDENTIFICATION_PREFIX value can be interpreted as the string "HypErSIS".
```

## Config Script

`EtwEventMon` offers the ability to specify in great detail which ETW provider classes and event types should be activated 
and recorded. The intercepted event signaling can be filtered using complex rules based on all common event attributes.

All of this is configured exclusively via a configuration file that is specified via the command line argument `--etw-configfile`. 
If no configuration file is specified, no provider classes are activated via VMI, but all event signalings are still 
intercepted and all events are logged unfiltered.

The configuration file does not use declarative configuration parameters, as is common with other configuration files.
Instead, an imperative programming language is used to specify which steps should be performed following the interception 
of an ETW event signaling. This imperative language has been specifically designed for the event filtering requirements 
of this DRAKVUF plugin.

Do not think this implementation is slow, because for each event signaling the program/script must be read, parsed and processed 
line by line. That is not how it works. When the `EtwEventMon` plugin starts, the entire configuration script is read and compiled 
into a sequence of binary byte code instructions. This byte code instructions are executed at runtime by a software processor. 
The byte code instruction set and software processor were specifically designed for the very fast filtering of ETW event signals 
in this plugin. This allows for extremely flexible filtering configuration while simultaneously ensuring very fast execution.

### Syntax



### Variables

To store values, the language defines the markup of variables. All varibales are static global. 
They will be declared at compile time and live from start of `EtwEventMon` plugin till ti's termination.
They all have global scope and can accessed from every code location (Even from before the place where they were declared.).
They all have global life time so values can be saved from one ETW event signaling to later ones.
If you want variables with a life time only for one ETW event signaling, 
clear the values of this variables on every new event extraction. 

### Datatypes

In order to cleanly store, interpret, and apply operations to data, the language uses a fixed/static data type system.
Each declared variable has a fixed data type that is specified at the time of declaration and does not change 
from beginning to end.

| Datatype           | var name prefix       | literal schema/example                         | description                          |
|--------------------|-----------------------|------------------------------------------------|--------------------------------------|
| SignedNumber       | `si_<var_name>`       | ` 256 `                                        | 64 bit signed integer (SINT64)       |
| UnsignedNumber     | `ui_<var_name>`       | ` U741 `                                       | 64 bit unsigned integer (UINT64)     |
| Guid               | `guid_<var_name>`     | ` {550E8400-E29B-11D4-A716-446655440000} `     | GUID (128 bit)                       |
|                    |                       | ` {Provider-Class-Name} `                      |                                      |
| String8            | `str8_<var_name>`     | ` "..." `                                      | 8 bit string (Windows ASCII string)  |
| String16           | `str16_<var_name>`    | ` W"..." `                                     | 16 bit string (Windows wide string)  |
| FlagField          | `flags_<var_name>`    | ` B'--X-'--X-'----'XX-X'-X-X'XXXX'---X'XX--' ` | 64 bit flag field                    |
|                    |                       | ` N'0x10'0x200'0x814' `                        |                                      |
|                    |                       | ` N'25'16'32' `                                |                                      |
|                    |                       | ` N'0xFFFF'FFBA' `                             |                                      |
|                    |                       |                                                |                                      |
| SignedNumberSet    | `siset_<var_name>`    | ` [125,-26,45,-4789] `                         | set of SignedNumbers                 |
| UnsignedNumberSet  | `uiset_<var_name>`    | ` [U365,U45,U96] `                             | set of UnsignedNumbers               |
| GuidSet            | `guidset_<var_name>`  | ` [{...},{...},{...},{...}] `                  | set of GUIDs                         |
| String8Set         | `str8set_<var_name>`  | ` ["...","...","..."] `                        | set of 8 bit strings                 |
| Strin16Set         | `str16set_<var_name>` | ` [W"...",W"...",W"..."] `                     | set of 16 bit strings                |

#### Operations on SignedNumbers

- static compile time variable declaration
  - ` !VAR  <si_var> `
  - ` !VAR  <si_var>  :=  <si_var/si_literal> `
- assignment
  - ` ASSIGN  <si_var>  :=  <si_var/si_literal> `
- arithmetic
  - ` ADD  <si_var>  +=  <si_var/si_literal> `
  - ` SUB  <si_var>  -=  <si_var/si_literal> `
  - ` MUL  <si_var>  *=  <si_var/si_literal> `
  - ` DIV  <si_var>  /=  <si_var/si_literal> `
  - ` MOD  <si_var>  %=  <si_var/si_literal> `
- converts
  - ` CONVERT  <si_var>  :=  <ui_var> `
  - ` CONVERT  <ui_var>  :=  <si_var> `
- printing
  - ` PRINT  <si_var/si_literal> `
  - ` PRINT  <si_var/si_literal>  <str8_var/str8_literal> `

#### Operations on UnsignedNumbers

- static compile time variable declaration
  - ` !VAR  <ui_var> `
  - ` !VAR  <ui_var>  :=  <ui_var/ui_literal> `
- assignment
  - ` ASSIGN  <ui_var>  :=  <ui_var/ui_literal> `
- arithmetic
  - ` ADD  <ui_var>  +=  <ui_var/ui_literal> `
  - ` SUB  <ui_var>  -=  <ui_var/ui_literal> `
  - ` MUL  <ui_var>  *=  <ui_var/ui_literal> `
  - ` DIV  <ui_var>  /=  <ui_var/ui_literal> `
  - ` MOD  <ui_var>  %=  <ui_var/ui_literal> `
- converts
  - ` CONVERT  <si_var>  :=  <ui_var> `
  - ` CONVERT  <ui_var>  :=  <si_var> `
- printing
  - ` PRINT  <ui_var/ui_literal> `
  - ` PRINT  <ui_var/ui_literal>  <str8_var/str8_literal> `

#### Operations on GUIDs

- static compile time variable declaration
  - ` !VAR  <guid_var> `
  - ` !VAR  <guid_var>  :=  <guid_var/guid_literal> `
- assignment
  - ` ASSIGN  <guid_var>  :=  <guid_var/guid_literal> `
- converts
  - ` CONVERT  <str8_var>   :=  <guid_var> `
  - ` CONVERT  <str16_var>  :=  <guid_var> `
- printing
  - ` PRINT  <guid_var/guid_literal> `
  - ` PRINT  <guid_var/guid_literal>  <str8_var/str8_literal> `

#### Operations on 8 bit strings

- static compile time variable declaration
  - ` !VAR  <str8_var> `
  - ` !VAR  <str8_var>  :=  <str8_var/str8_literal> `
- assignment
  - ` ASSIGN  <str8_var>  :=  <str8_var/str8_literal> `
- converts
  - ` CONVERT  <str8_var>   :=  <str16_var> `
  - ` CONVERT  <str16_var>  :=  <str8_var> `
- printing
  - ` PRINT  <str8_var/str8_literal> `
  - ` PRINT  <str8_var/str8_literal>  <str8_var/str8_literal> `

#### Operations on 16 bit strings

- static compile time variable declaration
  - ` !VAR  <str16_var> `
  - ` !VAR  <str16_var>  :=  <str16_var/str16_literal> `
- assignment
  - ` ASSIGN  <str16_var>  :=  <str16_var/str16_literal> `
- converts
  - ` CONVERT  <str8_var>   :=  <str16_var> `
  - ` CONVERT  <str16_var>  :=  <str8_var> `
- printing
  - ` PRINT  <str16_var/str16_literal> `
  - ` PRINT  <str16_var/str16_literal>  <str8_var/str8_literal> `

#### Operations on FlagFields

- static compile time variable declaration
  - ` !VAR  <flags_var> `
  - ` !VAR  <flags_var>  :=  <flags_var/flags_literal> `
- static compile time modifications
  - ` !ADD  <flags_var>  <-  <flags_var/flags_literal> `
- assignment
  - ` ASSIGN  <flags_var>  :=  <flags_var/flags_literal> `
- flags operations
  - ` COMBINE   <flags_var>  <-  <flags_var/flags_literal> `
  - ` ERASE     <flags_var>  ->  <flags_var/flags_literal> `
  - ` CLEARALL  <flags_var> `
  - ` SETALL    <flags_var> `
- printing
  - ` PRINT  <str8_var/str8_literal> `
  - ` PRINT  <str8_var/str8_literal>  <str8_var/str8_literal> `

#### Operations on all types of sets

- static compile time variable declaration
  - ` !VAR  <set_var> `
  - ` !VAR  <set_var>  :=  <set_var/set_literal> `
- static compile time modifications
  - ` !ADD  <set_var>  <-  <var/literal> `
- assignment
  - ` ASSIGN  <set_var>  :=  <set_var/set_literal> `
- set operations
  - ` CLEAR      <set_var> `
  - ` INSERT     <set_var>  <-  <var/literal> `
  - ` REMOVE     <set_var>  ->  <var/literal> `
  - ` MERGE      <set_var>  <-  <set_var/set_literal>`
  - ` DIFF       <set_var>  ->  <set_var/set_literal>`
  - ` INTERSECT  <set_var>  <>  <set_var/set_literal>`
- special conversions
  - ` CONVERT  <siset_var>  :=  <uiset_var> `
  - ` CONVERT  <uiset_var>  :=  <siset_var> `
  - ` CONVERT  <str8set_var>   :=  <guidset_var> `
  - ` CONVERT  <str16set_var>  :=  <guidset_var> `
  - ` CONVERT  <str8set_var>   :=  <str16set_var> `
  - ` CONVERT  <str16set_var>  :=  <str8set_var> `
- printing
  - ` PRINT  <set_var/set_literal> `
  - ` PRINT  <set_var/set_literal>  <str8_var/str8_literal> `


### Static compile time statements

All statements their keywords begin with an exclamation mark `!` are staic compile time statements. 
They are used to declare things like variables or to perform actions at compile time.

#### Declaration of variables

The declaration of a variable consists of the static compile time keyword `!VAR` followed by the identifier (name) of the variable.

`!VAR  <var_name>`

A variable can also be initialized with a value at compile time when it is declared.

`!VAR  <var_name>  :=  <literal>`

ATTENTION: You are not completely free here. The variable name must be conform with fixed naming schema. 
The language uses a fixed type system and the data type will be specified by the prefix of the variable name.

| Datatype           | var name prefix       | description                         |
|--------------------|-----------------------|-------------------------------------|
| SignedNumber       | `si_<var_name>`       | 64 bit signed integer (SINT64)      |
| UnsignedNumber     | `ui_<var_name>`       | 64 bit unsigned integer (UINT64)    |
| Guid               | `guid_<var_name>`     | GUID (128 bit)                      |
| String8            | `str8_<var_name>`     | 8 bit string (Windows ASCI string)  |
| String16           | `str16_<var_name>`    | 16 bit string (Windows wide string) |
| FlagField          | `flags_<var_name>`    | 64 bit flag field                   |
|                    |                       |                                     |
| SignedNumberSet    | `siset_<var_name>`    | set of SignedNumbers                |
| UnsignedNumberSet  | `uiset_<var_name>`    | set of UnsignedNumbers              |
| GuidSet            | `guidset_<var_name>`  | set of GUIDs                        |
| String8Set         | `str8set_<var_name>`  | set of 8 bit strings                |
| Strin16Set         | `str16set_<var_name>` | set of 16 bit strings               |

The language does not support any variant of implicite data type casts.
In an assignment, the data type of the literal on the right side must exactly match 
the data type of the variable on the left side.

The static compile time declaration statements can be placed at every location in the config script because they deos not result
in any knid of byte code instructions. 

#### Modification of varibales

It is possible to add an elements to a set statically at compile time. This operation is available for all sets.

`!ADD  <set_var>  <-  <var/literal>`

For flag fields there is also an static compile time `!ADD` operation which sets certain bits of a flag field 
variable at compile time.

`!ADD  <flags_var>  <-  <flags_var/flags_literal>`

### Assigments and operatons

#### Assignments

Assigments operations can performed on varibales and literals of all data types included all set data type.

`ASSIGN  <var>  :=  <var/literal/event_attr>`

#### Arithmetic

Arithmetic operations can only performed on variables and literals of type SignedNumber and UnsignedNumber.

`ADD  <var>  +=  <var/literal>` \
`SUB  <var>  -=  <var/literal>` \
`MUL  <var>  *=  <var/literal>` \
`DIV  <var>  /=  <var/literal>` \
`MOD  <var>  %=  <var/literal>`

#### Bit operations

Bit operations can only be performed on variables and literals of type FlagsField

`COMBINE   <flags_var>  <-  <flags_var/flags_literal>` \
`ERASE     <flags_var>  ->  <flags_var/flags_literal>` \
`CLEARALL  <flags_var>` \
`SETALL    <flags_var>`

#### Set operations

Set operations can only be performed on variables and literals of any set type

`CLEAR   <set_var>`

`INSERT  <set_var>  ->  <var/literal>` \
`REMOVE  <set_var>  ->  <var/literal>` 

`MERGE      <set_var>  <-  <set_var/set_literal>` \
`DIFF       <set_var>  ->  <set_var/set_literal>` \
`INTERSECT  <set_var>  <>  <set_var/set_literal>`

### Conversions

#### Conversion betwenn signed und unsigned numbers
`CONVERT  <ui_var>  :=  <si_var>` \
`CONVERT  <si_var>  :=  <ui_var>`

`CONVERT  <uiset_var>  :=  <siset_var>` \
`CONVERT  <siset_var>  :=  <uiset_var>`

#### Conversion between GUIDs and strings
`CONVERT  <str8_var>   :=  <guid_var>` \
`CONVERT  <str16_var>  :=  <guid_var>`

`CONVERT  <str8set_var>   :=  <guidset_var>` \
`CONVERT  <str16set_var>  :=  <guidset_var>`

#### Conversion between 8 bit and 16 bit strings
`CONVERT  <str8_var>   :=  <str16_var>` \
`CONVERT  <str16_var>  :=  <str8_var>`

`CONVERT  <str8set_var>   :=  <str16set_var>` \
`CONVERT  <str16set_var>  :=  <str8set_var>`

### Printing

To print a debug message use the `PRINT_MESSAGE` instruction with a message string you want to print. \
`PRINT_MESSAGE  <str8_var/str8_literal>`

Example: \
`PRINT_MESSAGE  "Hello World!"`

The instruction `PRINT` can be used to print the value of a variable or an already determined event attribute. \
You can provide an additional message string that will printed related to the data value. \   
`PRINT  <var/literal/event_attr>` \
`PRINT  <var/literal/event_attr>  <str8_var/str8_literal>`

Example: \
`PRINT  str8set_processNames  "List of tracked process names: "`

You can print the whole event with all determined attributes. 
Only the attributes of the event determined up to this point are printed. \
`PRINT_EVENT`

The instruction `PRINT PROVIDER` allows you to print a specific provider class or a list of all provider classes. \
A specific provider class will be specified by it's GUID.
`PRINT  PROVIDER  <guid_var/guid_literal>` \
`PRINT  PROVIDER  ALL`

For debug purpose you can print the disassembly of the compiled byte code. \¸
`PRINT_PROGRAM`

For debug purpose you can print the current execution state included all variables and their values. \
`PRINT_STATE`

### Control flow and branching

`.<label>:`

`JUMP  <label>`

`IF  <var/literal/event_attr>  <op>  <var/literal>  GOTO  <label>`

#### Conditions

| Data Type      | Possible Conditions                                      |
|----------------|----------------------------------------------------------|
| UnsignedNumber | `IF  <var/literal>  ==  <var/literal>`                   |
| SignedNumber   | `IF  <var/literal>  !=  <var/literal>`                   |
|                | `IF  <var/literal>  <   <var/literal>`                   |
|                | `IF  <var/literal>  <=  <var/literal>`                   |
|                | `IF  <var/literal>  >   <var/literal>`                   |
|                | `IF  <var/literal>  >=  <var/literal>`                   |
|                |                                                          |
| GUID           | `IF  <var/literal>  ==  <var/literal>`                   |
|                | `IF  <var/literal>  !=  <var/literal>`                   |
|                |                                                          |
| String8        | `IF  <var/literal>  ==           <var/literal>`          |
| String16       | `IF  <var/literal>  CONTAIN      <var/literal>`          |
|                | `IF  <var/literal>  !=           <var/literal>`          |
|                | `IF  <var/literal>  NOT_CONTAIN  <var/literal>`          |
|                |                                                          |
| FlagFields     | `IF  <var/literal>  MATCH_ANY      <var/literal>`        |
|                | `IF  <var/literal>  MATCH_ALL      <var/literal>` ( == ) |
|                | `IF  <var/literal>  NOT_MATCH_ANY  <var/literal>` ( != ) |
|                | `IF  <var/literal>  NOT_MATCH_ALL  <var/literal>`        |

| Data Type         | Possible Conditions                                                    |
|-------------------|------------------------------------------------------------------------|
| UnsignedNumberSet | `IF  <set_var/set_literal>  CONTAIN      <var/literal>`                |
| SignedNumberSet   | `IF  <set_var/set_literal>  NOT_CONTAIN  <var/literal>`                |
| GuidSet           |                                                                        |
|                   | `IF  <set_var/set_literal>  ==          <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  !=          <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  SUBSET      <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  NOT_SUBSET  <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  DISJOINT    <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  INTERSECT   <set_var/set_literal>`         |
|                   |                                                                        |
| String8Set        | `IF  <set_var/set_literal>  CONTAIN_EQUAL       <var/literal>`         |
| String16Set       | `IF  <set_var/set_literal>  CONTAIN_SUBSTR      <var/literal>`         |
|                   | `IF  <set_var/set_literal>  NOT_CONTAIN_EQUAL   <var/literal>`         |
|                   | `IF  <set_var/set_literal>  NOT_CONTAIN_SUBSTR  <var/literal>`         |
|                   | `IF  <set_var/set_literal>  ANY_IN      <var/literal>`                 |
|                   | `IF  <set_var/set_literal>  ALL_IN      <var/literal>`                 |
|                   | `IF  <set_var/set_literal>  NOT_ANY_IN  <var/literal>`                 |
|                   | `IF  <set_var/set_literal>  NOT_ALL_IN  <var/literal>`                 |
|                   |                                                                        |
|                   | `IF  <set_var/set_literal>  ==          <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  !=          <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  SUBSET      <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  NOT_SUBSET  <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  DISJOINT    <set_var/set_literal>`         |
|                   | `IF  <set_var/set_literal>  INTERSECT   <set_var/set_literal>`         |

#### Predicated termination

`IF  <var/literal/event_attr>  <op>  <var/literal>  ABORT` \
`IF  <var/literal/event_attr>  <op>  <var/literal>  ABORT  SUPPRESS` \
`IF  <var/literal/event_attr>  <op>  <var/literal>  WRITE_EVENT` \
`IF  <var/literal/event_attr>  <op>  <var/literal>  WRITE_EVENT  SUPPRESS` \
`IF  <var/literal/event_attr>  <op>  <var/literal>  DETERMINE_ALL_AND_WRITE_EVENT` \
`IF  <var/literal/event_attr>  <op>  <var/literal>  DETERMINE_ALL_AND_WRITE_EVENT  USE_DRAKVUF` \
`IF  <var/literal/event_attr>  <op>  <var/literal>  DETERMINE_ALL_AND_WRITE_EVENT  SUPPRESS` \
`IF  <var/literal/event_attr>  <op>  <var/literal>  DETERMINE_ALL_AND_WRITE_EVENT  SUPPRESS  USE_DRAKVUF`

### Initialization and interception of ETW event signalings

The config script language defines two main control flows, the initialization routine and the event interception routine.
The initialization routine will be executed ones at the start of the `EtwEventMon` plugin. 
The event interception routine will be executed on very intercepted ETW event signaling.

There are two pre defined system labels to specify the begin of the routines: 
- ` .init     ` start of initialization routine (ones at start of EtwEventMon)  
- ` .on_event ` start of the event interception routine (on every intercepted event signaling)

The control flow of the initialization routine starts at the `.init:` label and ends with the `INIT_COMPLETE` instruction.
Initialization routines will commently used to initialize filter variables and activate ETW provider classes.

The control flow of the event interception routine starts at the `.on_event:` label and ends in one of two actions. \
If you do not want to log the current ETW event, the control flow should come to an abort instruction. \
If you want to log the current ETW event, the control flow should reach any of the several event write instructions.
Event interception routines contain the filter program that decides whether an event should be logged or not.
Furthermore this program specifies which and how event attributes should be determined.

```
           .on_init:
               |
               V
  ( your initialization program )
               |
               V
         INIT_COMPLETE

         .on_event:
              |
              V
    (your filter program)
     |                |
     V                V
   ABORT          WRITE_EVENT
```

Keywords for aborting:
- ` ABORT `
- ` ABORT  SUPPRESS `

Keywords for event logging:
- ` WRITE_EVENT `
- ` WRITE_EVENT  SUPPRESS `
- ` DETERMINE_ALL_AND_WRITE_EVENT `
- ` DETERMINE_ALL_AND_WRITE_EVENT  SUPPRESS `
- ` DETERMINE_ALL_AND_WRITE_EVENT  USE_DRAKVUF  SUPPRESS `
- ` DETERMINE_ALL_AND_WRITE_EVENT  USE_DRAKVUF  SUPPRESS `

After an abortion or the logging of an event the control flow of event signaling inside the guest software 
iside the VM will be continued. If the event signaling in the ETW API should not be continued 
within the guest software, but should instead be returned to the caller, the keyword `SUPPRESS` can be appended. 

When an event is written, only the event attributes that were previously explicitly determined via VMI are written.

If all event attributes that have not yet been explicitly determined are to be determined using VMI, 
the instruction `DETERMINE_ALL` can be used. The instruction only performs VMI reads for the event attributes 
that have not been previously determined. On determination operations you can append the `USE_DRAKVUF` keyword
to specify that `EtwEventMon` should use functions of `libDrakvuf` to determine some of the common even attributes
instead of own implementations.

You can use all aborting and event logging instructions as predicated operations in every if statement:
```
IF  <left>  ==  <right>  ABORT  SUPPRESS
IF  <left>  NOT_IN  <right>  WRITE_EVENT  SUPPRESS
IF  <left>  CONTAIN  <right>  DETERMINE_ALL_AND_WRITE_EVENT  SUPPRESS  USE_DRAKVUF
```

### Event Attributes

| ETW Event Attribute       | Data Type                       | required explicite determination | `USE_DRAKVUF` possible |
|---------------------------|---------------------------------|----------------------------------|------------------------|
| `header.CapturedCount`    | UnsignedNumber                  | no                               | no                     |
| `header.WriitenCount`     | UnsignedNumber                  | no                               | no                     |
| `header.Timestamp`        | UnsignedNumber (UNIX Timestamp) | no                               | no                     |
| `header.ExtractionMethod` | UnsignedNumber (ENUM)           | no                               | no                     |
|                           |                                 |                                  |                        |
| `context.CpuID`           | UnsignedNumber                  | yes                              | yes                    |
| `context.IRQL`            | UnsignedNumber                  | yes                              | yes                    |
| `context.TID`             | UnsignedNumber                  | yes                              | yes                    |
| `context.PID`             | UnsignedNumber                  | yes                              | yes                    |
| `context.PPID`            | UnsignedNumber                  | yes                              | yes                    |
| `context.ProcessName`     | String8                         | yes                              | yes                    |
| `context.ExePathName`     | String16                        | yes                              | yes                    |
|                           |                                 |                                  |                        |
| `event.ProviderClass`     | GUID                            | yes                              | no                     |
| `event.ID`                | UnsignedNumber                  | yes                              | no                     |
| `event.Version`           | UnsignedNumber                  | yes                              | no                     |
| `event.Channel`           | UnsignedNumber                  | yes                              | no                     |
| `event.Level`             | UnsignedNumber                  | yes                              | no                     |
| `event.Opcode`            | UnsignedNumber                  | yes                              | no                     |
| `event.Task`              | UnsignedNumber                  | yes                              | no                     |
| `event.Keywords`          | FlagField                       | yes                              | no                     |
| `event.Payload`           | <DATA>                          | yes                              | no                     |

#### Determination

`DETERMINE  <event_attr>` \
`DETERMINE  <event_attr>  USE_DRAKVUF`

`DETERMINE_ALL` \
`DETERMINE_ALL  USE_DRAKVUF`

`DETERMINE_ALL_AND_WRITE_EVENT` \
`DETERMINE_ALL_AND_WRITE_EVENT  USE_DRAKVUF` \
`DETERMINE_ALL_AND_WRITE_EVENT  SUPPRESS  USE_DRAKVUF` \
`DETERMINE_ALL_AND_WRITE_EVENT  SUPPRESS  USE_DRAKVUF`

#### Print event attributes

`PRINT  <event_attr>` \
`PRINT  <event_attr>  <str8_var/str8_literal>`

#### Usage of event attributes inside statements

`ASSIGN  <var>  :=  <event_attr>` \
`INSERT  <set_var>  <-  <event_attr>` \
`REMOVE  <set_var>  ->  <event_attr>`

There are special complex operations for FlagsField attributes like `event.Keywords`:

`COMBINE  <flags_var>  <-  <event_attr>` \
`ERASE    <flags_var>  ->  <event_attr>`

#### Usage of event attributes inside conditions

| Data Type      | Event Attributes          | Possible Conditions                                                  |
|----------------|---------------------------|----------------------------------------------------------------------|
| UnsignedNumber | `header.CapturedCount`    | `IF  <event_attr>  ==  <ui_var/ui_literal>`                          |
|                | `header.WriitenCount`     | `IF  <event_attr>  !=  <ui_var/ui_literal>`                          |
|                | `header.Timestamp`        | `IF  <event_attr>  <   <ui_var/ui_literal>`                          |
|                | `header.ExtractionMethod` | `IF  <event_attr>  <=  <ui_var/ui_literal>`                          |
|                | `context.CpuID`           | `IF  <event_attr>  >   <ui_var/ui_literal>`                          |
|                | `context.IRQL`            | `IF  <event_attr>  >=  <ui_var/ui_literal>`                          |
|                | `context.TID`             |                                                                      |
|                | `context.PID`             | `IF  <event_attr>  IN      <uiset_var/uiset_literal>`                |
|                | `context.PPID`            | `IF  <event_attr>  NOT_IN  <uiset_var/uiset_literal>`                |
|                | `event.ID`                |                                                                      |
|                | `event.Version`           |                                                                      |
|                | `event.Channel`           |                                                                      |
|                | `event.Level`             |                                                                      |
|                | `event.Opcode`            |                                                                      |
|                | `event.task`              |                                                                      |
|                |                           |                                                                      |
| GUID           | `event.ProviderClass`     | `IF  <event_attr>  ==  <guid_var/guid_literal>`                      |
|                |                           | `IF  <event_attr>  !=  <guid_var/guid_literal>`                      |
|                |                           |                                                                      |
|                |                           | `IF  <event_attr>  IN      <guidset_var/guidset_literal>`            |
|                |                           | `IF  <event_attr>  NOT_IN  <guidset_var/guidset_literal>`            |
|                |                           |                                                                      |
| String8        | `context.ProcessName`     | `IF  <event_attr>  ==  <str8_var/str8_literal>`                      |
|                |                           | `IF  <event_attr>  !=  <str8_var/str8_literal>`                      |
|                |                           | `IF  <event_attr>  CONTAIN      <str8_var/str8_literal>`             |
|                |                           | `IF  <event_attr>  NOT_CONTAIN  <str8_var/str8_literal>`             |
|                |                           |                                                                      |
|                |                           | `IF  <event_attr>  IN_EQUAL       <str8set_var/str8set_literal>`     |
|                |                           | `IF  <event_attr>  IN_SUBSTR      <str8set_var/str8set_literal>`     |
|                |                           | `IF  <event_attr>  NOT_IN_EQUAL   <str8set_var/str8set_literal>`     |
|                |                           | `IF  <event_attr>  NOT_IN_SUBSTR  <str8set_var/str8set_literal>`     |
|                |                           | `IF  <event_attr>  CONTAIN_ANY      <str8set_var/str8set_literal>`   |
|                |                           | `IF  <event_attr>  CONTAIN_ALL      <str8set_var/str8set_literal>`   |
|                |                           | `IF  <event_attr>  NOT_CONTAIN_ANY  <str8set_var/str8set_literal>`   |
|                |                           | `IF  <event_attr>  NOT_CONTAIN_ALL  <str8set_var/str8set_literal>`   |
|                |                           |                                                                      |
| String16       | `context.ExePathName`     | `IF  <event_attr>  ==  <str16_var/str16_literal>`                    |
|                |                           | `IF  <event_attr>  !=  <str16_var/str16_literal>`                    |
|                |                           | `IF  <event_attr>  CONTAIN      <str16_var/str16_literal>`           |
|                |                           | `IF  <event_attr>  NOT_CONTAIN  <str16_var/str16_literal>`           |
|                |                           |                                                                      |
|                |                           | `IF  <event_attr>  IN_EQUAL       <str16set_var/str16set_literal>`   |
|                |                           | `IF  <event_attr>  IN_SUBSTR      <str16set_var/str16set_literal>`   |
|                |                           | `IF  <event_attr>  NOT_IN_EQUAL   <str16set_var/str16set_literal>`   |
|                |                           | `IF  <event_attr>  NOT_IN_SUBSTR  <str16set_var/str16set_literal>`   |
|                |                           | `IF  <event_attr>  CONTAIN_ANY      <str16set_var/str16set_literal>` |
|                |                           | `IF  <event_attr>  CONTAIN_ALL      <str16set_var/str16set_literal>` |
|                |                           | `IF  <event_attr>  NOT_CONTAIN_ANY  <str16set_var/str16set_literal>` |
|                |                           | `IF  <event_attr>  NOT_CONTAIN_ALL  <str16set_var/str16set_literal>` |
|                |                           |                                                                      |
| FlagsField     | `event.Keywords`          | `IF  <event_attr>  MATCH_ANY      <flags_var/flags_literal>`         |
|                |                           | `IF  <event_attr>  MATCH_ALL      <flags_var/flags_literal>` ( == )  |
|                |                           | `IF  <event_attr>  NOT_MATCH_ANY  <flags_var/flags_literal>` ( != )  |
|                |                           | `IF  <event_attr>  NOT_MATCH_ALL  <flags_var/flags_literal>`         |


### Provider class activation

#### Initialization 

`PROVIDER  <guid_var/guid_literal>  INIT` \
`PROVIDER  <guid_var/guid_literal>  INIT  USE_DRAKVUF`

`PROVIDER  ALL  INIT` \
`PROVIDER  ALL  INIT  USE_DRAKVUF`

#### Update

`PROVIDER  <guid_var/guid_literal>  UPDATE` \
`PROVIDER  <guid_var/guid_literal>  UPDATE  USE_DRAKVUF`

`PROVIDER  ALL  UPDATE` \
`PROVIDER  ALL  UPDATE  USE_DRAKVUF`

#### Print Provider Class configuration

`PRINT  PROVIDER  <guid_var/guid_literal>` \
`PRINT  PROVIDER  ALL`

#### Provider class modification

`PROVIDER  <guid_var/guid_literal>  ENABLE` \
`PROVIDER  <guid_var/guid_literal>  DISABLE`

`PROVIDER  <guid_var/guid_literal>  SUPPRESS_POSITIVE_REQUESTS` \
`PROVIDER  <guid_var/guid_literal>  SUPPRESS_NEGATIVE_REQUESTS` \
`PROVIDER  <guid_var/guid_literal>  NOT_SUPPRESS_POSITIVE_REQUESTS` \
`PROVIDER  <guid_var/guid_literal>  NOT_SUPPRESS_NEGATIVE_REQUESTS`

`PROVIDER  <guid_var/guid_literal>  SET  <prov_attr>  :=  <var/literal>`

| Provider Class Attribute | Data Type      | Operations                                           |
|--------------------------|----------------|------------------------------------------------------|
| `levelFilter`            | UnsignedNumber | `SET levelFilter := <ui_var/ui_literal>`             |
|                          |                |                                                      |
| `anyKeywordsFilter`      | FlagField      | `SET anyKeywordsFilter := <flags_var/flags_literal>` |
|                          |                | `ADD anyKeywordsFilter <- <flags_var/flags_literal>` |
|                          |                | `DEL anyKeywordsFilter -> <flags_var/flags_literal>` |
|                          |                |                                                      |
| `anyKeywordsFilter`      | FlagField      | `SET anyKeywordsFilter := <flags_var/flags_literal>` |
|                          |                | `ADD anyKeywordsFilter <- <flags_var/flags_literal>` |
|                          |                | `DEL anyKeywordsFilter -> <flags_var/flags_literal>` |

#### Transactional modifications

`PROVIDER  <guid_var/guid_literal>  START_EDIT` \
`PROVIDER  <guid_var/guid_literal>  END_EDIT`

```
!VAR  guid_procProvClass  :=  {Microsoft-Windows-Kernel-Process}

PROVIDER  guid_procProvClass  START_EDIT

PROVIDER  guid_procProvClass  ENABLE
PROVIDER  guid_procProvClass  SET  levelFilter       := N'10' 
PROVIDER  guid_procProvClass  ADD  anyKeywordsFilter <- N'0x10'   # process starts stops
PROVIDER  guid_procProvClass  ADD  anyKeywordsFilter <- N'0x20'   # thread  starts stops
PROVIDER  guid_procProvClass  ADD  anyKeywordsFilter <- N'0x40'   # image   loads  unloads
PROVIDER  guid_procProvClass  SUPPRESS_POSITIVE_REQUESTS  

PROVIDER  guid_procProvClass  END_EDIT
```

```
!VAR  guid_procProvClass  :=  {Microsoft-Windows-Kernel-Process}

PROVIDER  guid_procProvClass  ENABLE  START_EDIT
PROVIDER  guid_procProvClass  SET  levelFilter       := N'10' 
PROVIDER  guid_procProvClass  ADD  anyKeywordsFilter <- N'0x10'   # process starts stops
PROVIDER  guid_procProvClass  ADD  anyKeywordsFilter <- N'0x20'   # thread  starts stops
PROVIDER  guid_procProvClass  ADD  anyKeywordsFilter <- N'0x40'   # image   loads  unloads
PROVIDER  guid_procProvClass  SUPPRESS_POSITIVE_REQUESTS  END_EDIT
```

### Examples

#### Log specific process, file and registry events

#### Count all registry events

#### Taint tracking with child processes

## Binary Output Format: XED2

```
ExtractedEtwEvent                                                                                            --|-
    Header                                                                                    --|-             | size
        MAN EtwEventHeader  header                                                              | headerSize   |
                                                                                                |              |
        OPT STR8            processName   only be written if the flag used.processName is set   |              |
                                                                                                |              |
        OPT Alignment(2)                  only be written if the flag used.exePathName is set   |              |
            STR16           exePathName                                                         |              |
                                                                                              --|-             |
                                                                                                               |
                                                                                              --|-             |
    OPT Alignment(8)                      only be written if the flag used.payload is set       | payloadSize  |
        Byte[]              payload       same format as event payloads in ETL files            |              |
                                                                                              --|-             |
                                                                                                               |
    MAN Alignment(8)                                                                                           |
                                                                                                             --|-
```

```
ETW Event Header Struct Layout  (96 Bytes)

      |=========================================|=========================================|
   0  | size               .                    | headerSize         .                    |
      |--------------------|--------------------|-----------------------------------------|
   4  | extractionMethod   | <reserved>         | used               .                    |
      |--------------------|--------------------|-----------------------------------------|
   8  | writtenEventCount  .                    .                    .                    |
      |                                                                                   |
      |                    .                    .                    .                    |
      |-----------------------------------------------------------------------------------|
  16  | capturedEventCount .                    .                    .                    |
      |                                                                                   |   all fields
      |                    .                    .                    .                    |   are always
      |-----------------------------------------------------------------------------------|     valid
  24  | timestamp          .                    .                    .                    |
      |                                                                                   |       ^
      |                    .                    .                    .                    |       |
      |===================================================================================|  -----------
  32  | providerClassGUID  .                    .                    .                    |       |
      |                                                                                   |       V
      |                    .                    .                    .                    |
      |                                                                                   |   all fields
      |                    .                    .                    .                    |    are only
      |                                                                                   |  valid if the
      |                    .                    .                    .                    |  corresponding
      |-----------------------------------------|--------------------|--------------------|    used flag
  48  | eventID            .                    | eventVersion       | eventChannel       |     is set
      |--------------------|--------------------|--------------------|--------------------|
  52  | eventLevel         | eventOpcode        | eventTask          .                    |
      |--------------------|--------------------|-----------------------------------------|
  56  | eventKeywords      .                    .                    .                    |
      |                                                                                   |
      |                    .                    .                    .                    |
      |-----------------------------------------------------------------------------------|
  64  | threadID           .                    .                    .                    |
      |                                                                                   |
      |                    .                    .                    .                    |
      |-----------------------------------------------------------------------------------|
  72  | processID          .                    .                    .                    |
      |                                                                                   |
      |                    .                    .                    .                    |
      |-----------------------------------------------------------------------------------|
  80  | parentProcessID    .                    .                    .                    |
      |                                                                                   |
      |                    .                    .                    .                    |
      |-----------------------------------------------------------------------------------|
  88  | cpuID              .                    .                    .                    |
      |--------------------|--------------------|-----------------------------------------|
  92  | irql               | <reserved>         | payloadSize        .                    |
      |====================|====================|=========================================|
```

```
struct EtwEventHeader {
    SIZE16      size;                   //  0
    SIZE16      headerSize;             //  2
    ENUM8_EM    extractionMethod;       //  4       UnsignedNumber   < special values >
    PAD8        reserved1;              //  5
    FLAG16_USED used;                   //  6
    COUNT64     writtenEventCount;      //  8       UnsignedNumber
    COUNT64     capturedEventCount;     // 16       UnsignedNumber
    TIME64      timestamp;              // 24       UnsignedNumber   < time >

    GUID providerClassGUID;             // 32       GUID

    UINT16 eventID;                     // 48       UnsignedNumber
    UINT8  eventVersion;                // 50       UnsignedNumber
    UINT8  eventChannel;                // 51       UnsignedNumber
    UINT8  eventLevel;                  // 52       UnsignedNumber   < special values >
    UINT8  eventOpcode;                 // 53       UnsignedNumber
    UINT16 eventTask;                   // 54       UnsignedNumber
    FLAG64 eventKeywords;               // 56       FlagField

    UINT64 threadID;                    // 64       UnsignedNumber
    UINT64 processID;                   // 72       UnsignedNumber
    UINT64 parentProcessID;             // 80       UnsignedNumber
    UINT32 cpuID;                       // 88       UnsignedNumber
    UINT8  irql;                        // 92       UnsignedNumber
    PAD8   reserved2;                   // 93

    SIZE16 payloadSize;                 // 94
};
```

```
struct UsedFlagField
{
    BOOL providerClassGUID : 1;     //  0

    BOOL eventID       : 1;         //  1
    BOOL eventVersion  : 1;         //  2
    BOOL eventChannel  : 1;         //  3
    BOOL eventLevel    : 1;         //  4
    BOOL eventOpcode   : 1;         //  5
    BOOL eventTask     : 1;         //  6
    BOOL eventKeywords : 1;         //  7

    BOOL cpuID           : 1;       //  8
    BOOL irql            : 1;       //  9
    BOOL threadID        : 1;       // 10
    BOOL processID       : 1;       // 11
    BOOL parentProcessID : 1;       // 12
    BOOL processName     : 1;       // 13
    BOOL exePathName     : 1;       // 14

    BOOL payload : 1;               // 15
};
typedef UsedFlagField FLAG16_USED;
```

```
enum ExtractionMethod : ENUM8
{
    EXTRACTION_METHOD__APPEND                        = 0,
    EXTRACTION_METHOD__KM__ETW_WRITE_EX__64          = 1,
    EXTRACTION_METHOD__UM__ETWP_EVENT_WRITE_FULL__64 = 2,

    // Further methods are expected in future
};
typedef ExtractionMethod ENUM8_EM;
```

* **Examples:**
  * [xed2_format.pdf](https://gitlab.internet-sicherheit.de/hypersis/hypersis-drakvuf/-/blob/etw-plugin-feature/src/plugins/etweventmon/xed2_format.pdf?ref_type=heads)
  * [etw.xed2](https://gitlab.internet-sicherheit.de/hypersis/hypersis-drakvuf/-/blob/etw-plugin-feature/src/plugins/etweventmon/etw.xed2?ref_type=heads)
