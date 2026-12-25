#include "go_asm.h"
#include "textflag.h"

GLOBL	·rtlPcToFileHeaderHook(SB), RODATA, $8
DATA	·rtlPcToFileHeaderHook(SB)/8, $rtlPcToFileHeader<>(SB)

TEXT rtlPcToFileHeader<>(SB), NOSPLIT|NOFRAME, $0-0
	MOVD	$·loadedAddressRanges(SB), R2
	MOVD	(R2), R2
	JMP	check

next:
	MOVD	addressRange_next(R2), R2

check:
	CBZ	R2, forward
	MOVD	addressRange_start(R2), R3
	CMP	R3, R0
	BLO	next
	MOVD	addressRange_end(R2), R3
	CMP	R3, R0
	BHS	next
	MOVD	$rtlPcToFileHeader<>(SB), R0

forward:
	MOVD	$·originalRtlPcToFileHeader(SB), R2
	MOVD	(R2), R2
	JMP	(R2)
