
	file format mach-o arm64

Disassembly of section __TEXT,__text:

0000000100006390 <_blst_p1_mult>:
100006390:     	cmp	x3, #0xaf
100006394:     	b.hi	0x1000063a0 <_blst_p1_mult+0x10>
100006398:     	cbz	x3, 0x100006434 <_blst_p1_mult+0xa4>
10000639c:     	b	0x1000064bc <_POINTonE1_mult_w4>
1000063a0:     	cmp	x3, #0x100
1000063a4:     	b.hi	0x100006430 <_blst_p1_mult+0xa0>
1000063a8:     	sub	sp, sp, #0x50
1000063ac:     	stp	x22, x21, [sp, #0x20]
1000063b0:     	stp	x20, x19, [sp, #0x30]
1000063b4:     	stp	x29, x30, [sp, #0x40]
1000063b8:     	add	x29, sp, #0x40
1000063bc:     	mov	x19, x1
1000063c0:     	mov	x20, x0
1000063c4:     	mov	x11, #0x0               ; =0
1000063c8:     	mov	x8, #0x0                ; =0
1000063cc:     	mov	x21, x3
1000063d0:     	add	x9, x3, #0x7
1000063d4:     	lsr	x9, x9, #3
1000063d8:     	mov	w12, #0xff              ; =255
1000063dc:     	mov	x10, sp
1000063e0:     	ldrb	w13, [x2, x8]
1000063e4:     	and	w12, w13, w12
1000063e8:     	strb	w12, [x10, x11]
1000063ec:     	add	x11, x11, #0x1
1000063f0:     	cmp	x11, x9
1000063f4:     	csetm	w12, lo
1000063f8:     	cinc	x8, x8, lo
1000063fc:     	cmp	x11, #0x20
100006400:     	b.ne	0x1000063e0 <_blst_p1_mult+0x50>
100006404:     	mov	x22, x2
100006408:     	adrp	x1, 0x100048000 <GCC_except_table687+0x1c>
10000640c:     	add	x1, x1, #0x800
100006410:     	mov	x0, sp
100006414:     	bl	0x10000f8e0 <_check_mod_256>
100006418:     	cbz	x0, 0x100006480 <_blst_p1_mult+0xf0>
10000641c:     	mov	x2, sp
100006420:     	mov	x0, x20
100006424:     	mov	x1, x19
100006428:     	bl	0x100006740 <_POINTonE1_mult_glv>
10000642c:     	b	0x100006494 <_blst_p1_mult+0x104>
100006430:     	b	0x100006cf0 <_POINTonE1_mult_w5>
100006434:     	str	xzr, [x0]
100006438:     	str	xzr, [x0, #0x8]
10000643c:     	str	xzr, [x0, #0x10]
100006440:     	str	xzr, [x0, #0x18]
100006444:     	str	xzr, [x0, #0x20]
100006448:     	str	xzr, [x0, #0x28]
10000644c:     	str	xzr, [x0, #0x30]
100006450:     	str	xzr, [x0, #0x38]
100006454:     	str	xzr, [x0, #0x40]
100006458:     	str	xzr, [x0, #0x48]
10000645c:     	str	xzr, [x0, #0x50]
100006460:     	str	xzr, [x0, #0x58]
100006464:     	str	xzr, [x0, #0x60]
100006468:     	str	xzr, [x0, #0x68]
10000646c:     	str	xzr, [x0, #0x70]
100006470:     	str	xzr, [x0, #0x78]
100006474:     	str	xzr, [x0, #0x80]
100006478:     	str	xzr, [x0, #0x88]
10000647c:     	ret
100006480:     	mov	x0, x20
100006484:     	mov	x1, x19
100006488:     	mov	x2, x22
10000648c:     	mov	x3, x21
100006490:     	bl	0x100006cf0 <_POINTonE1_mult_w5>
100006494:     	str	xzr, [sp]
100006498:     	str	xzr, [sp, #0x8]
10000649c:     	str	xzr, [sp, #0x10]
1000064a0:     	str	xzr, [sp, #0x18]
1000064a4:     	mov	x8, sp
1000064a8:     	ldp	x29, x30, [sp, #0x40]
1000064ac:     	ldp	x20, x19, [sp, #0x30]
1000064b0:     	ldp	x22, x21, [sp, #0x20]
1000064b4:     	add	sp, sp, #0x50
1000064b8:     	ret

0000000100007bb0 <_blst_p2_mult>:
100007bb0:     	cmp	x3, #0x8f
100007bb4:     	b.hi	0x100007bc0 <_blst_p2_mult+0x10>
100007bb8:     	cbz	x3, 0x100007c54 <_blst_p2_mult+0xa4>
100007bbc:     	b	0x100007d24 <_POINTonE2_mult_w4>
100007bc0:     	cmp	x3, #0x100
100007bc4:     	b.hi	0x100007c50 <_blst_p2_mult+0xa0>
100007bc8:     	sub	sp, sp, #0x50
100007bcc:     	stp	x22, x21, [sp, #0x20]
100007bd0:     	stp	x20, x19, [sp, #0x30]
100007bd4:     	stp	x29, x30, [sp, #0x40]
100007bd8:     	add	x29, sp, #0x40
100007bdc:     	mov	x19, x1
100007be0:     	mov	x20, x0
100007be4:     	mov	x11, #0x0               ; =0
100007be8:     	mov	x8, #0x0                ; =0
100007bec:     	mov	x21, x3
100007bf0:     	add	x9, x3, #0x7
100007bf4:     	lsr	x9, x9, #3
100007bf8:     	mov	w12, #0xff              ; =255
100007bfc:     	mov	x10, sp
100007c00:     	ldrb	w13, [x2, x8]
100007c04:     	and	w12, w13, w12
100007c08:     	strb	w12, [x10, x11]
100007c0c:     	add	x11, x11, #0x1
100007c10:     	cmp	x11, x9
100007c14:     	csetm	w12, lo
100007c18:     	cinc	x8, x8, lo
100007c1c:     	cmp	x11, #0x20
100007c20:     	b.ne	0x100007c00 <_blst_p2_mult+0x50>
100007c24:     	mov	x22, x2
100007c28:     	adrp	x1, 0x100048000 <GCC_except_table687+0x1c>
100007c2c:     	add	x1, x1, #0x800
100007c30:     	mov	x0, sp
100007c34:     	bl	0x10000f8e0 <_check_mod_256>
100007c38:     	cbz	x0, 0x100007ce8 <_blst_p2_mult+0x138>
100007c3c:     	mov	x2, sp
100007c40:     	mov	x0, x20
100007c44:     	mov	x1, x19
100007c48:     	bl	0x100007fdc <_POINTonE2_mult_gls>
100007c4c:     	b	0x100007cfc <_blst_p2_mult+0x14c>
100007c50:     	b	0x1000084dc <_POINTonE2_mult_w5>
100007c54:     	str	xzr, [x0]
100007c58:     	str	xzr, [x0, #0x8]
100007c5c:     	str	xzr, [x0, #0x10]
100007c60:     	str	xzr, [x0, #0x18]
100007c64:     	str	xzr, [x0, #0x20]
100007c68:     	str	xzr, [x0, #0x28]
100007c6c:     	str	xzr, [x0, #0x30]
100007c70:     	str	xzr, [x0, #0x38]
100007c74:     	str	xzr, [x0, #0x40]
100007c78:     	str	xzr, [x0, #0x48]
100007c7c:     	str	xzr, [x0, #0x50]
100007c80:     	str	xzr, [x0, #0x58]
100007c84:     	str	xzr, [x0, #0x60]
100007c88:     	str	xzr, [x0, #0x68]
100007c8c:     	str	xzr, [x0, #0x70]
100007c90:     	str	xzr, [x0, #0x78]
100007c94:     	str	xzr, [x0, #0x80]
100007c98:     	str	xzr, [x0, #0x88]
100007c9c:     	str	xzr, [x0, #0x90]
100007ca0:     	str	xzr, [x0, #0x98]
100007ca4:     	str	xzr, [x0, #0xa0]
100007ca8:     	str	xzr, [x0, #0xa8]
100007cac:     	str	xzr, [x0, #0xb0]
100007cb0:     	str	xzr, [x0, #0xb8]
100007cb4:     	str	xzr, [x0, #0xc0]
100007cb8:     	str	xzr, [x0, #0xc8]
100007cbc:     	str	xzr, [x0, #0xd0]
100007cc0:     	str	xzr, [x0, #0xd8]
100007cc4:     	str	xzr, [x0, #0xe0]
100007cc8:     	str	xzr, [x0, #0xe8]
100007ccc:     	str	xzr, [x0, #0xf0]
100007cd0:     	str	xzr, [x0, #0xf8]
100007cd4:     	str	xzr, [x0, #0x100]
100007cd8:     	str	xzr, [x0, #0x108]
100007cdc:     	str	xzr, [x0, #0x110]
100007ce0:     	str	xzr, [x0, #0x118]
100007ce4:     	ret
100007ce8:     	mov	x0, x20
100007cec:     	mov	x1, x19
100007cf0:     	mov	x2, x22
100007cf4:     	mov	x3, x21
100007cf8:     	bl	0x1000084dc <_POINTonE2_mult_w5>
100007cfc:     	str	xzr, [sp]
100007d00:     	str	xzr, [sp, #0x8]
100007d04:     	str	xzr, [sp, #0x10]
100007d08:     	str	xzr, [sp, #0x18]
100007d0c:     	mov	x8, sp
100007d10:     	ldp	x29, x30, [sp, #0x40]
100007d14:     	ldp	x20, x19, [sp, #0x30]
100007d18:     	ldp	x22, x21, [sp, #0x20]
100007d1c:     	add	sp, sp, #0x50
100007d20:     	ret

0000000100008840 <_blst_fr_inverse>:
100008840:     	sub	sp, sp, #0x70
100008844:     	stp	x20, x19, [sp, #0x50]
100008848:     	stp	x29, x30, [sp, #0x60]
10000884c:     	add	x29, sp, #0x60
100008850:     	mov	x19, x0
100008854:     	adrp	x8, 0x100059000 <dyld_stub_binder+0x100059000>
100008858:     	ldr	x8, [x8, #0xbe8]
10000885c:     	ldr	x8, [x8]
100008860:     	stur	x8, [x29, #-0x18]
100008864:     	adrp	x20, 0x100048000 <GCC_except_table687+0x1c>
100008868:     	add	x20, x20, #0x800
10000886c:     	adrp	x3, 0x100048000 <GCC_except_table687+0x1c>
100008870:     	add	x3, x3, #0xd88
100008874:     	add	x0, sp, #0x8
100008878:     	mov	x2, x20
10000887c:     	bl	0x10000fa40 <_ct_inverse_mod_256>
100008880:     	add	x1, sp, #0x8
100008884:     	mov	x0, x19
100008888:     	mov	x2, x20
10000888c:     	mov	x3, #-0x100000001       ; =-4294967297
100008890:     	bl	0x10000f4a0 <_redc_mont_256>
100008894:     	adrp	x1, 0x100048000 <GCC_except_table687+0x1c>
100008898:     	add	x1, x1, #0xbe0
10000889c:     	mov	x0, x19
1000088a0:     	mov	x2, x19
1000088a4:     	mov	x3, x20
1000088a8:     	mov	x4, #-0x100000001       ; =-4294967297
1000088ac:     	bl	0x10000f060 <_mul_mont_sparse_256>
1000088b0:     	ldur	x8, [x29, #-0x18]
1000088b4:     	adrp	x9, 0x100059000 <dyld_stub_binder+0x100059000>
1000088b8:     	ldr	x9, [x9, #0xbe8]
1000088bc:     	ldr	x9, [x9]
1000088c0:     	cmp	x9, x8
1000088c4:     	b.ne	0x1000088d8 <_blst_fr_inverse+0x98>
1000088c8:     	ldp	x29, x30, [sp, #0x60]
1000088cc:     	ldp	x20, x19, [sp, #0x50]
1000088d0:     	add	sp, sp, #0x70
1000088d4:     	ret
1000088d8:     	bl	0x100046b10 <dyld_stub_binder+0x100046b10>

00000001000088dc <_blst_fr_mul>:
1000088dc:     	adrp	x3, 0x100048000 <GCC_except_table687+0x1c>
1000088e0:     	add	x3, x3, #0x800
1000088e4:     	mov	x4, #-0x100000001       ; =-4294967297
1000088e8:     	b	0x10000f060 <_mul_mont_sparse_256>
