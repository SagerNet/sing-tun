#include "go_asm.h"
#include "textflag.h"

GLOBL	·rtlPcToFileHeaderHook(SB), RODATA, $8
DATA	·rtlPcToFileHeaderHook(SB)/8, $rtlPcToFileHeader<>(SB)

TEXT rtlPcToFileHeader<>(SB), NOSPLIT|NOFRAME, $0-0
	MOVQ	·loadedAddressRanges(SB), AX
	JMP	check

next:
	MOVQ	addressRange_next(AX), AX

check:
	TESTQ	AX, AX
	JZ	forward
	CMPQ	CX, addressRange_start(AX)
	JCS	next
	CMPQ	CX, addressRange_end(AX)
	JCC	next
	LEAQ	rtlPcToFileHeader<>(SB), CX

forward:
	MOVQ	·originalRtlPcToFileHeader(SB), AX
	JMP	AX
