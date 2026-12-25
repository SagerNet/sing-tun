#include "go_asm.h"
#include "textflag.h"

GLOBL	·rtlPcToFileHeaderHook(SB), RODATA, $4
DATA	·rtlPcToFileHeaderHook(SB)/4, $rtlPcToFileHeader<>(SB)

TEXT rtlPcToFileHeader<>(SB), NOSPLIT|NOFRAME, $0-0
	MOVL	4(SP), CX
	MOVL	·loadedAddressRanges(SB), AX
	JMP	check

next:
	MOVL	addressRange_next(AX), AX

check:
	TESTL	AX, AX
	JZ	forward
	CMPL	CX, addressRange_start(AX)
	JCS	next
	CMPL	CX, addressRange_end(AX)
	JCC	next
	MOVL	$rtlPcToFileHeader<>(SB), AX
	MOVL	AX, 4(SP)

forward:
	MOVL	·originalRtlPcToFileHeader(SB), AX
	JMP	AX
