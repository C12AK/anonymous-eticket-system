
	file format mach-o arm64

Disassembly of section __TEXT,__text:

000000010000653c <_blst_p1_mult>:
10000653c:     	cmp	x3, #0xaf
100006540:     	b.hi	0x10000654c <_blst_p1_mult+0x10>
100006544:     	cbz	x3, 0x1000065e0 <_blst_p1_mult+0xa4>
100006548:     	b	0x100006668 <_POINTonE1_mult_w4>
10000654c:     	cmp	x3, #0x100
100006550:     	b.hi	0x1000065dc <_blst_p1_mult+0xa0>
100006554:     	sub	sp, sp, #0x50
100006558:     	stp	x22, x21, [sp, #0x20]
10000655c:     	stp	x20, x19, [sp, #0x30]
100006560:     	stp	x29, x30, [sp, #0x40]
100006564:     	add	x29, sp, #0x40
100006568:     	mov	x19, x1
10000656c:     	mov	x20, x0
100006570:     	mov	x11, #0x0               ; =0
100006574:     	mov	x8, #0x0                ; =0
100006578:     	mov	x21, x3
10000657c:     	add	x9, x3, #0x7
100006580:     	lsr	x9, x9, #3
100006584:     	mov	w12, #0xff              ; =255
100006588:     	mov	x10, sp
10000658c:     	ldrb	w13, [x2, x8]
100006590:     	and	w12, w13, w12
100006594:     	strb	w12, [x10, x11]
100006598:     	add	x11, x11, #0x1
10000659c:     	cmp	x11, x9
1000065a0:     	csetm	w12, lo
1000065a4:     	cinc	x8, x8, lo
1000065a8:     	cmp	x11, #0x20
1000065ac:     	b.ne	0x10000658c <_blst_p1_mult+0x50>
1000065b0:     	mov	x22, x2
1000065b4:     	adrp	x1, 0x100048000 <GCC_except_table446+0x88>
1000065b8:     	add	x1, x1, #0xe40
1000065bc:     	mov	x0, sp
1000065c0:     	bl	0x10000ff20 <_check_mod_256>
1000065c4:     	cbz	x0, 0x10000662c <_blst_p1_mult+0xf0>
1000065c8:     	mov	x2, sp
1000065cc:     	mov	x0, x20
1000065d0:     	mov	x1, x19
1000065d4:     	bl	0x1000068ec <_POINTonE1_mult_glv>
1000065d8:     	b	0x100006640 <_blst_p1_mult+0x104>
1000065dc:     	b	0x100006e9c <_POINTonE1_mult_w5>
1000065e0:     	str	xzr, [x0]
1000065e4:     	str	xzr, [x0, #0x8]
1000065e8:     	str	xzr, [x0, #0x10]
1000065ec:     	str	xzr, [x0, #0x18]
1000065f0:     	str	xzr, [x0, #0x20]
1000065f4:     	str	xzr, [x0, #0x28]
1000065f8:     	str	xzr, [x0, #0x30]
1000065fc:     	str	xzr, [x0, #0x38]
100006600:     	str	xzr, [x0, #0x40]
100006604:     	str	xzr, [x0, #0x48]
100006608:     	str	xzr, [x0, #0x50]
10000660c:     	str	xzr, [x0, #0x58]
100006610:     	str	xzr, [x0, #0x60]
100006614:     	str	xzr, [x0, #0x68]
100006618:     	str	xzr, [x0, #0x70]
10000661c:     	str	xzr, [x0, #0x78]
100006620:     	str	xzr, [x0, #0x80]
100006624:     	str	xzr, [x0, #0x88]
100006628:     	ret
10000662c:     	mov	x0, x20
100006630:     	mov	x1, x19
100006634:     	mov	x2, x22
100006638:     	mov	x3, x21
10000663c:     	bl	0x100006e9c <_POINTonE1_mult_w5>
100006640:     	str	xzr, [sp]
100006644:     	str	xzr, [sp, #0x8]
100006648:     	str	xzr, [sp, #0x10]
10000664c:     	str	xzr, [sp, #0x18]
100006650:     	mov	x8, sp
100006654:     	ldp	x29, x30, [sp, #0x40]
100006658:     	ldp	x20, x19, [sp, #0x30]
10000665c:     	ldp	x22, x21, [sp, #0x20]
100006660:     	add	sp, sp, #0x50
100006664:     	ret

0000000100007e64 <_blst_p2_mult>:
100007e64:     	cmp	x3, #0x8f
100007e68:     	b.hi	0x100007e74 <_blst_p2_mult+0x10>
100007e6c:     	cbz	x3, 0x100007f08 <_blst_p2_mult+0xa4>
100007e70:     	b	0x100007fd8 <_POINTonE2_mult_w4>
100007e74:     	cmp	x3, #0x100
100007e78:     	b.hi	0x100007f04 <_blst_p2_mult+0xa0>
100007e7c:     	sub	sp, sp, #0x50
100007e80:     	stp	x22, x21, [sp, #0x20]
100007e84:     	stp	x20, x19, [sp, #0x30]
100007e88:     	stp	x29, x30, [sp, #0x40]
100007e8c:     	add	x29, sp, #0x40
100007e90:     	mov	x19, x1
100007e94:     	mov	x20, x0
100007e98:     	mov	x11, #0x0               ; =0
100007e9c:     	mov	x8, #0x0                ; =0
100007ea0:     	mov	x21, x3
100007ea4:     	add	x9, x3, #0x7
100007ea8:     	lsr	x9, x9, #3
100007eac:     	mov	w12, #0xff              ; =255
100007eb0:     	mov	x10, sp
100007eb4:     	ldrb	w13, [x2, x8]
100007eb8:     	and	w12, w13, w12
100007ebc:     	strb	w12, [x10, x11]
100007ec0:     	add	x11, x11, #0x1
100007ec4:     	cmp	x11, x9
100007ec8:     	csetm	w12, lo
100007ecc:     	cinc	x8, x8, lo
100007ed0:     	cmp	x11, #0x20
100007ed4:     	b.ne	0x100007eb4 <_blst_p2_mult+0x50>
100007ed8:     	mov	x22, x2
100007edc:     	adrp	x1, 0x100048000 <GCC_except_table446+0x88>
100007ee0:     	add	x1, x1, #0xe40
100007ee4:     	mov	x0, sp
100007ee8:     	bl	0x10000ff20 <_check_mod_256>
100007eec:     	cbz	x0, 0x100007f9c <_blst_p2_mult+0x138>
100007ef0:     	mov	x2, sp
100007ef4:     	mov	x0, x20
100007ef8:     	mov	x1, x19
100007efc:     	bl	0x100008290 <_POINTonE2_mult_gls>
100007f00:     	b	0x100007fb0 <_blst_p2_mult+0x14c>
100007f04:     	b	0x100008790 <_POINTonE2_mult_w5>
100007f08:     	str	xzr, [x0]
100007f0c:     	str	xzr, [x0, #0x8]
100007f10:     	str	xzr, [x0, #0x10]
100007f14:     	str	xzr, [x0, #0x18]
100007f18:     	str	xzr, [x0, #0x20]
100007f1c:     	str	xzr, [x0, #0x28]
100007f20:     	str	xzr, [x0, #0x30]
100007f24:     	str	xzr, [x0, #0x38]
100007f28:     	str	xzr, [x0, #0x40]
100007f2c:     	str	xzr, [x0, #0x48]
100007f30:     	str	xzr, [x0, #0x50]
100007f34:     	str	xzr, [x0, #0x58]
100007f38:     	str	xzr, [x0, #0x60]
100007f3c:     	str	xzr, [x0, #0x68]
100007f40:     	str	xzr, [x0, #0x70]
100007f44:     	str	xzr, [x0, #0x78]
100007f48:     	str	xzr, [x0, #0x80]
100007f4c:     	str	xzr, [x0, #0x88]
100007f50:     	str	xzr, [x0, #0x90]
100007f54:     	str	xzr, [x0, #0x98]
100007f58:     	str	xzr, [x0, #0xa0]
100007f5c:     	str	xzr, [x0, #0xa8]
100007f60:     	str	xzr, [x0, #0xb0]
100007f64:     	str	xzr, [x0, #0xb8]
100007f68:     	str	xzr, [x0, #0xc0]
100007f6c:     	str	xzr, [x0, #0xc8]
100007f70:     	str	xzr, [x0, #0xd0]
100007f74:     	str	xzr, [x0, #0xd8]
100007f78:     	str	xzr, [x0, #0xe0]
100007f7c:     	str	xzr, [x0, #0xe8]
100007f80:     	str	xzr, [x0, #0xf0]
100007f84:     	str	xzr, [x0, #0xf8]
100007f88:     	str	xzr, [x0, #0x100]
100007f8c:     	str	xzr, [x0, #0x108]
100007f90:     	str	xzr, [x0, #0x110]
100007f94:     	str	xzr, [x0, #0x118]
100007f98:     	ret
100007f9c:     	mov	x0, x20
100007fa0:     	mov	x1, x19
100007fa4:     	mov	x2, x22
100007fa8:     	mov	x3, x21
100007fac:     	bl	0x100008790 <_POINTonE2_mult_w5>
100007fb0:     	str	xzr, [sp]
100007fb4:     	str	xzr, [sp, #0x8]
100007fb8:     	str	xzr, [sp, #0x10]
100007fbc:     	str	xzr, [sp, #0x18]
100007fc0:     	mov	x8, sp
100007fc4:     	ldp	x29, x30, [sp, #0x40]
100007fc8:     	ldp	x20, x19, [sp, #0x30]
100007fcc:     	ldp	x22, x21, [sp, #0x20]
100007fd0:     	add	sp, sp, #0x50
100007fd4:     	ret

0000000100008af4 <_blst_fr_inverse>:
100008af4:     	sub	sp, sp, #0x70
100008af8:     	stp	x20, x19, [sp, #0x50]
100008afc:     	stp	x29, x30, [sp, #0x60]
100008b00:     	add	x29, sp, #0x60
100008b04:     	mov	x19, x0
100008b08:     	adrp	x8, 0x100059000 <dyld_stub_binder+0x100059000>
100008b0c:     	ldr	x8, [x8, #0xbe8]
100008b10:     	ldr	x8, [x8]
100008b14:     	stur	x8, [x29, #-0x18]
100008b18:     	adrp	x20, 0x100048000 <GCC_except_table446+0x88>
100008b1c:     	add	x20, x20, #0xe40
100008b20:     	adrp	x3, 0x100049000 <_BLS12_381_Rx+0x50>
100008b24:     	add	x3, x3, #0x3c8
100008b28:     	add	x0, sp, #0x8
100008b2c:     	mov	x2, x20
100008b30:     	bl	0x100010080 <_ct_inverse_mod_256>
100008b34:     	add	x1, sp, #0x8
100008b38:     	mov	x0, x19
100008b3c:     	mov	x2, x20
100008b40:     	mov	x3, #-0x100000001       ; =-4294967297
100008b44:     	bl	0x10000fae0 <_redc_mont_256>
100008b48:     	adrp	x1, 0x100049000 <_BLS12_381_Rx+0x50>
100008b4c:     	add	x1, x1, #0x220
100008b50:     	mov	x0, x19
100008b54:     	mov	x2, x19
100008b58:     	mov	x3, x20
100008b5c:     	mov	x4, #-0x100000001       ; =-4294967297
100008b60:     	bl	0x10000f6a0 <_mul_mont_sparse_256>
100008b64:     	ldur	x8, [x29, #-0x18]
100008b68:     	adrp	x9, 0x100059000 <dyld_stub_binder+0x100059000>
100008b6c:     	ldr	x9, [x9, #0xbe8]
100008b70:     	ldr	x9, [x9]
100008b74:     	cmp	x9, x8
100008b78:     	b.ne	0x100008b8c <_blst_fr_inverse+0x98>
100008b7c:     	ldp	x29, x30, [sp, #0x60]
100008b80:     	ldp	x20, x19, [sp, #0x50]
100008b84:     	add	sp, sp, #0x70
100008b88:     	ret
100008b8c:     	bl	0x100047150 <dyld_stub_binder+0x100047150>

0000000100008b90 <_blst_fr_mul>:
100008b90:     	adrp	x3, 0x100048000 <GCC_except_table446+0x88>
100008b94:     	add	x3, x3, #0xe40
100008b98:     	mov	x4, #-0x100000001       ; =-4294967297
100008b9c:     	b	0x10000f6a0 <_mul_mont_sparse_256>
