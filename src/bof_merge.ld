SECTIONS {
    .text : {
        *(.text .text.*)
        *(.rdata)
        *(.rdata$zzz)
        *(.rdata$.refptr.*)
        *(.data .data.*)
        *(.bss .bss.*)
    }
}
