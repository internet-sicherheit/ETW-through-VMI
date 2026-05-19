/**
 * HypErSIS DRAKVUF YaraScan Plugin
 *
 * This DRAKVUF plugin was created in the HypErSIS reseach project.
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


#define ESC_RESET "\e[0m"

#define ESC_BOLD   "\e[1m"
#define ESC_UNBOLD "\e[21m"

#define ESC_FG_DARK_BLACK    "\e[30m"
#define ESC_FG_LIGHT_BLACK   "\e[90m"
#define ESC_FG_DARK_RED      "\e[31m"
#define ESC_FG_LIGHT_RED     "\e[91m"
#define ESC_FG_DARK_GREEN    "\e[32m"
#define ESC_FG_LIGHT_GREEN   "\e[92m"
#define ESC_FG_DARK_YELLOW   "\e[33m"
#define ESC_FG_LIGHT_YELLOW  "\e[93m"
#define ESC_FG_DARK_BLUE     "\e[34m"
#define ESC_FG_LIGHT_BLUE    "\e[94m"
#define ESC_FG_DARK_MAGENTA  "\e[35m"
#define ESC_FG_LIGHT_MAGENTA "\e[95m"
#define ESC_FG_DARK_CYAN     "\e[36m"
#define ESC_FG_LIGHT_CYAN    "\e[96m"
#define ESC_FG_DARK_WHITE    "\e[37m"
#define ESC_FG_LIGHT_WHITE   "\e[97m"

#define ESC_BG_DARK_BLACK    "\e[40m"
#define ESC_BG_LIGHT_BLACK   "\e[100m"
#define ESC_BG_DARK_RED      "\e[41m"
#define ESC_BG_LIGHT_RED     "\e[101m"
#define ESC_BG_DARK_GREEN    "\e[42m"
#define ESC_BG_LIGHT_GREEN   "\e[102m"
#define ESC_BG_DARK_YELLOW   "\e[43m"
#define ESC_BG_LIGHT_YELLOW  "\e[103m"
#define ESC_BG_DARK_BLUE     "\e[44m"
#define ESC_BG_LIGHT_BLUE    "\e[104m"
#define ESC_BG_DARK_MAGENTA  "\e[45m"
#define ESC_BG_LIGHT_MAGENTA "\e[105m"
#define ESC_BG_DARK_CYAN     "\e[46m"
#define ESC_BG_LIGHT_CYAN    "\e[106m"
#define ESC_BG_DARK_WHITE    "\e[47m"
#define ESC_BG_LIGHT_WHITE   "\2[107m"
