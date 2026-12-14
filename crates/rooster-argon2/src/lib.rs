//! Runtime-dispatched AVX-512F and AVX2 Argon2id/Argon2i KDF for x86_64.

#[cfg(not(target_arch = "x86_64"))]
pub fn is_available() -> bool {
    false
}

#[cfg(not(target_arch = "x86_64"))]
pub fn hash_password_into_with_memory(
    _alg: argon2::Algorithm,
    _params: &argon2::Params,
    _pwd: &[u8],
    _salt: &[u8],
    _out: &mut [u8],
    _memory: &mut [argon2::Block],
) -> Result<(), &'static str> {
    Err("SIMD Argon2 requires x86_64")
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use argon2::{Algorithm, Block as Argon2Block, Params};
    use blake2::{
        Blake2b512, Blake2bVarCore,
        digest::{
            Digest,
            block_api::{UpdateCore, VariableOutputCore},
            block_buffer::LazyBuffer,
        },
    };
    #[cfg(feature = "parallel")]
    use rayon::iter::{IntoParallelIterator, ParallelIterator};
    use std::arch::x86_64::*;

    const SYNC_POINTS: usize = 4;
    const ADDRESSES_IN_BLOCK: usize = 128;
    const BLOCK_WORDS: usize = 128;
    const ARGON2_VERSION_13: u32 = 0x13;

    #[repr(C, align(64))]
    #[derive(Clone, Copy)]
    struct AlignedU64Block([u64; BLOCK_WORDS]);

    impl AlignedU64Block {
        const ZERO: Self = Self([0u64; BLOCK_WORDS]);
    }

    #[inline(always)]
    fn block_as_u64(block: &Argon2Block) -> &[u64; BLOCK_WORDS] {
        // SAFETY: `argon2::Block` is `#[repr(align(64))]` wrapping `[u64; 128]` with 64-byte alignment.
        unsafe { &*(block.as_ref().as_ptr().cast::<[u64; BLOCK_WORDS]>()) }
    }

    #[inline(always)]
    fn block_as_u64_mut(block: &mut Argon2Block) -> &mut [u64; BLOCK_WORDS] {
        // SAFETY: `argon2::Block` is `#[repr(align(64))]` wrapping `[u64; 128]` with 64-byte alignment.
        unsafe { &mut *(block.as_mut().as_mut_ptr().cast::<[u64; BLOCK_WORDS]>()) }
    }

    /// Variable-length BLAKE2b (`H'`) matching RFC 9106 Section 3.3 and `argon2 0.6.0`.
    fn blake2b_long(inputs: &[&[u8]], out: &mut [u8]) -> Result<(), &'static str> {
        if out.is_empty() {
            return Err("argon2 output too short");
        }
        let out_len = u32::try_from(out.len()).map_err(|_| "argon2 output too long")?;
        let len_bytes = out_len.to_le_bytes();

        if let Ok(mut hasher) = Blake2bVarCore::new(out.len()) {
            let mut buf = LazyBuffer::new(&len_bytes);
            for input in inputs {
                buf.digest_blocks(input, |blocks| hasher.update_blocks(blocks));
            }
            let mut full_out = Default::default();
            hasher.finalize_variable_core(&mut buf, &mut full_out);
            out.copy_from_slice(&full_out[..out.len()]);
            return Ok(());
        }

        let half_hash_len = <Blake2b512 as Digest>::output_size() / 2;
        let mut digest = Blake2b512::new();
        digest.update(len_bytes);
        for input in inputs {
            digest.update(input);
        }
        let mut last_output = digest.finalize();

        let (first_chunk, mut tail) = out.split_at_mut(half_hash_len);
        first_chunk.copy_from_slice(&last_output[..half_hash_len]);

        while tail.len() > 64 {
            let (chunk, next_tail) = tail.split_at_mut(half_hash_len);
            tail = next_tail;
            last_output = Blake2b512::digest(last_output);
            chunk.copy_from_slice(&last_output[..half_hash_len]);
        }

        let mut hasher = Blake2bVarCore::new(tail.len())
            .map_err(|_| "argon2 blake2b final output size error")?;
        let mut buf = LazyBuffer::new(&last_output);
        let mut full_out = Default::default();
        hasher.finalize_variable_core(&mut buf, &mut full_out);
        tail.copy_from_slice(&full_out[..tail.len()]);
        Ok(())
    }

    fn algorithm_id(alg: Algorithm) -> Result<u32, &'static str> {
        match alg {
            Algorithm::Argon2i => Ok(1),
            Algorithm::Argon2id => Ok(2),
            _ => Err("unsupported argon2 algorithm variant for SIMD backend"),
        }
    }

    fn initial_hash(
        alg_id: u32,
        params: &Params,
        pwd: &[u8],
        salt: &[u8],
        out_len: usize,
    ) -> Result<[u8; 64], &'static str> {
        let pwd_len = u32::try_from(pwd.len()).map_err(|_| "argon2 password too long")?;
        let salt_len = u32::try_from(salt.len()).map_err(|_| "argon2 salt too long")?;
        let out_len_u32 = u32::try_from(out_len).map_err(|_| "argon2 output too long")?;

        let mut digest = Blake2b512::new();
        digest.update(params.p_cost().to_le_bytes());
        digest.update(out_len_u32.to_le_bytes());
        digest.update(params.m_cost().to_le_bytes());
        digest.update(params.t_cost().to_le_bytes());
        digest.update(ARGON2_VERSION_13.to_le_bytes());
        digest.update(alg_id.to_le_bytes());
        digest.update(pwd_len.to_le_bytes());
        digest.update(pwd);
        digest.update(salt_len.to_le_bytes());
        digest.update(salt);
        // Secret and associated data are unused in LUKS2 (`Params::data()` is empty here).
        digest.update(0u32.to_le_bytes());
        digest.update((params.data().len() as u32).to_le_bytes());
        digest.update(params.data());
        Ok(digest.finalize().into())
    }

    // ========================================================================
    // AVX-512F compression kernel
    // ========================================================================

    #[inline]
    #[target_feature(enable = "avx512f")]
    unsafe fn g_avx512(a: &mut __m512i, b: &mut __m512i, c: &mut __m512i, d: &mut __m512i) {
        let t = _mm512_mul_epu32(*a, *b);
        *a = _mm512_add_epi64(*a, _mm512_add_epi64(*b, _mm512_add_epi64(t, t)));
        *d = _mm512_ror_epi64::<32>(_mm512_xor_si512(*d, *a));

        let t = _mm512_mul_epu32(*c, *d);
        *c = _mm512_add_epi64(*c, _mm512_add_epi64(*d, _mm512_add_epi64(t, t)));
        *b = _mm512_ror_epi64::<24>(_mm512_xor_si512(*b, *c));

        let t = _mm512_mul_epu32(*a, *b);
        *a = _mm512_add_epi64(*a, _mm512_add_epi64(*b, _mm512_add_epi64(t, t)));
        *d = _mm512_ror_epi64::<16>(_mm512_xor_si512(*d, *a));

        let t = _mm512_mul_epu32(*c, *d);
        *c = _mm512_add_epi64(*c, _mm512_add_epi64(*d, _mm512_add_epi64(t, t)));
        *b = _mm512_ror_epi64::<63>(_mm512_xor_si512(*b, *c));
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    unsafe fn blamka_round_avx512(
        a: &mut __m512i,
        b: &mut __m512i,
        c: &mut __m512i,
        d: &mut __m512i,
    ) {
        unsafe {
            g_avx512(a, b, c, d);
            *b = _mm512_permutex_epi64::<0x39>(*b);
            *c = _mm512_permutex_epi64::<0x4E>(*c);
            *d = _mm512_permutex_epi64::<0x93>(*d);
            g_avx512(a, b, c, d);
            *b = _mm512_permutex_epi64::<0x93>(*b);
            *c = _mm512_permutex_epi64::<0x4E>(*c);
            *d = _mm512_permutex_epi64::<0x39>(*d);
        }
    }

    const COL_IDX_LO: [i64; 8] = [0, 1, 8, 9, 2, 3, 10, 11];
    const COL_IDX_HI: [i64; 8] = [4, 5, 12, 13, 6, 7, 14, 15];
    const COL_INV_LO: [i64; 8] = [0, 1, 4, 5, 8, 9, 12, 13];
    const COL_INV_HI: [i64; 8] = [2, 3, 6, 7, 10, 11, 14, 15];

    #[inline]
    #[target_feature(enable = "avx512f")]
    unsafe fn compress_block_avx512(
        prev: &[u64; BLOCK_WORDS],
        ref_blk: &[u64; BLOCK_WORDS],
        dst: &mut [u64; BLOCK_WORDS],
        xor_dst: bool,
    ) {
        unsafe {
            let mut r = [_mm512_setzero_si512(); 16];
            let mut q = [_mm512_setzero_si512(); 16];

            let prev_ptr = prev.as_ptr().cast::<__m512i>();
            let ref_ptr = ref_blk.as_ptr().cast::<__m512i>();
            for (i, r_slot) in r.iter_mut().enumerate() {
                let vp = _mm512_load_si512(prev_ptr.add(i).cast());
                let vr = _mm512_load_si512(ref_ptr.add(i).cast());
                *r_slot = _mm512_xor_si512(vp, vr);
            }

            // Row-wise pass: process row pairs (0,1), (2,3), (4,5), (6,7).
            for pair in 0..4 {
                let base = pair * 4;
                let l0 = r[base];
                let h0 = r[base + 1];
                let l1 = r[base + 2];
                let h1 = r[base + 3];

                let mut a = _mm512_shuffle_i64x2::<0x44>(l0, l1);
                let mut b = _mm512_shuffle_i64x2::<0xEE>(l0, l1);
                let mut c = _mm512_shuffle_i64x2::<0x44>(h0, h1);
                let mut d = _mm512_shuffle_i64x2::<0xEE>(h0, h1);

                blamka_round_avx512(&mut a, &mut b, &mut c, &mut d);

                q[base] = _mm512_shuffle_i64x2::<0x44>(a, b);
                q[base + 1] = _mm512_shuffle_i64x2::<0x44>(c, d);
                q[base + 2] = _mm512_shuffle_i64x2::<0xEE>(a, b);
                q[base + 3] = _mm512_shuffle_i64x2::<0xEE>(c, d);
            }

            // Column-wise pass: process column quadruples (0..4) on even ZMMs, (4..8) on odd ZMMs.
            let idx_lo = _mm512_loadu_si512(COL_IDX_LO.as_ptr().cast());
            let idx_hi = _mm512_loadu_si512(COL_IDX_HI.as_ptr().cast());
            let inv_lo = _mm512_loadu_si512(COL_INV_LO.as_ptr().cast());
            let inv_hi = _mm512_loadu_si512(COL_INV_HI.as_ptr().cast());

            for o in 0..2 {
                let mut a01 = _mm512_permutex2var_epi64(q[o], idx_lo, q[o + 2]);
                let mut b01 = _mm512_permutex2var_epi64(q[o + 4], idx_lo, q[o + 6]);
                let mut c01 = _mm512_permutex2var_epi64(q[o + 8], idx_lo, q[o + 10]);
                let mut d01 = _mm512_permutex2var_epi64(q[o + 12], idx_lo, q[o + 14]);
                blamka_round_avx512(&mut a01, &mut b01, &mut c01, &mut d01);

                let mut a23 = _mm512_permutex2var_epi64(q[o], idx_hi, q[o + 2]);
                let mut b23 = _mm512_permutex2var_epi64(q[o + 4], idx_hi, q[o + 6]);
                let mut c23 = _mm512_permutex2var_epi64(q[o + 8], idx_hi, q[o + 10]);
                let mut d23 = _mm512_permutex2var_epi64(q[o + 12], idx_hi, q[o + 14]);
                blamka_round_avx512(&mut a23, &mut b23, &mut c23, &mut d23);

                q[o] = _mm512_permutex2var_epi64(a01, inv_lo, a23);
                q[o + 2] = _mm512_permutex2var_epi64(a01, inv_hi, a23);
                q[o + 4] = _mm512_permutex2var_epi64(b01, inv_lo, b23);
                q[o + 6] = _mm512_permutex2var_epi64(b01, inv_hi, b23);
                q[o + 8] = _mm512_permutex2var_epi64(c01, inv_lo, c23);
                q[o + 10] = _mm512_permutex2var_epi64(c01, inv_hi, c23);
                q[o + 12] = _mm512_permutex2var_epi64(d01, inv_lo, d23);
                q[o + 14] = _mm512_permutex2var_epi64(d01, inv_hi, d23);
            }

            let dst_ptr = dst.as_mut_ptr().cast::<__m512i>();
            if xor_dst {
                for i in 0..16 {
                    let prev_dst = _mm512_load_si512(dst_ptr.add(i).cast());
                    let res = _mm512_xor_si512(_mm512_xor_si512(q[i], r[i]), prev_dst);
                    _mm512_store_si512(dst_ptr.add(i).cast(), res);
                }
            } else {
                for i in 0..16 {
                    let res = _mm512_xor_si512(q[i], r[i]);
                    _mm512_store_si512(dst_ptr.add(i).cast(), res);
                }
            }
        }
    }

    // ========================================================================
    // AVX2 compression kernel
    // ========================================================================

    #[repr(C, align(32))]
    struct ShuffleMask([u8; 32]);

    const ROR16_MASK: ShuffleMask = ShuffleMask([
        2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12,
        13, 14, 15, 8, 9,
    ]);

    const ROR24_MASK: ShuffleMask = ShuffleMask([
        3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13,
        14, 15, 8, 9, 10,
    ]);

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn g_avx2(
        a: &mut __m256i,
        b: &mut __m256i,
        c: &mut __m256i,
        d: &mut __m256i,
        ror16: __m256i,
        ror24: __m256i,
    ) {
        let t = _mm256_mul_epu32(*a, *b);
        *a = _mm256_add_epi64(*a, _mm256_add_epi64(*b, _mm256_add_epi64(t, t)));
        *d = _mm256_shuffle_epi32::<0xB1>(_mm256_xor_si256(*d, *a));

        let t = _mm256_mul_epu32(*c, *d);
        *c = _mm256_add_epi64(*c, _mm256_add_epi64(*d, _mm256_add_epi64(t, t)));
        *b = _mm256_shuffle_epi8(_mm256_xor_si256(*b, *c), ror24);

        let t = _mm256_mul_epu32(*a, *b);
        *a = _mm256_add_epi64(*a, _mm256_add_epi64(*b, _mm256_add_epi64(t, t)));
        *d = _mm256_shuffle_epi8(_mm256_xor_si256(*d, *a), ror16);

        let t = _mm256_mul_epu32(*c, *d);
        *c = _mm256_add_epi64(*c, _mm256_add_epi64(*d, _mm256_add_epi64(t, t)));
        let x = _mm256_xor_si256(*b, *c);
        *b = _mm256_or_si256(_mm256_srli_epi64::<63>(x), _mm256_add_epi64(x, x));
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn blamka_round_avx2(
        a: &mut __m256i,
        b: &mut __m256i,
        c: &mut __m256i,
        d: &mut __m256i,
        ror16: __m256i,
        ror24: __m256i,
    ) {
        unsafe {
            g_avx2(a, b, c, d, ror16, ror24);
            *b = _mm256_permute4x64_epi64::<0x39>(*b);
            *c = _mm256_permute4x64_epi64::<0x4E>(*c);
            *d = _mm256_permute4x64_epi64::<0x93>(*d);
            g_avx2(a, b, c, d, ror16, ror24);
            *b = _mm256_permute4x64_epi64::<0x93>(*b);
            *c = _mm256_permute4x64_epi64::<0x4E>(*c);
            *d = _mm256_permute4x64_epi64::<0x39>(*d);
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn compress_block_avx2(
        prev: &[u64; BLOCK_WORDS],
        ref_blk: &[u64; BLOCK_WORDS],
        dst: &mut [u64; BLOCK_WORDS],
        xor_dst: bool,
    ) {
        unsafe {
            let ror16 = _mm256_load_si256(ROR16_MASK.0.as_ptr().cast());
            let ror24 = _mm256_load_si256(ROR24_MASK.0.as_ptr().cast());

            let mut r_blk = AlignedU64Block::ZERO;
            let mut q_blk = AlignedU64Block::ZERO;

            let prev_ptr = prev.as_ptr().cast::<__m256i>();
            let ref_ptr = ref_blk.as_ptr().cast::<__m256i>();
            let r_ptr = r_blk.0.as_mut_ptr().cast::<__m256i>();
            let q_ptr = q_blk.0.as_mut_ptr().cast::<__m256i>();

            // Compute R = prev ^ ref and run row-wise pass on each 16-word row.
            for row in 0..8 {
                let base = row * 4;
                let mut a = _mm256_xor_si256(
                    _mm256_load_si256(prev_ptr.add(base)),
                    _mm256_load_si256(ref_ptr.add(base)),
                );
                let mut b = _mm256_xor_si256(
                    _mm256_load_si256(prev_ptr.add(base + 1)),
                    _mm256_load_si256(ref_ptr.add(base + 1)),
                );
                let mut c = _mm256_xor_si256(
                    _mm256_load_si256(prev_ptr.add(base + 2)),
                    _mm256_load_si256(ref_ptr.add(base + 2)),
                );
                let mut d = _mm256_xor_si256(
                    _mm256_load_si256(prev_ptr.add(base + 3)),
                    _mm256_load_si256(ref_ptr.add(base + 3)),
                );

                _mm256_store_si256(r_ptr.add(base), a);
                _mm256_store_si256(r_ptr.add(base + 1), b);
                _mm256_store_si256(r_ptr.add(base + 2), c);
                _mm256_store_si256(r_ptr.add(base + 3), d);

                blamka_round_avx2(&mut a, &mut b, &mut c, &mut d, ror16, ror24);

                _mm256_store_si256(q_ptr.add(base), a);
                _mm256_store_si256(q_ptr.add(base + 1), b);
                _mm256_store_si256(q_ptr.add(base + 2), c);
                _mm256_store_si256(q_ptr.add(base + 3), d);
            }

            // Column-wise pass: each column i uses pairs of 128-bit lanes across rows 0..8.
            let q128 = q_blk.0.as_mut_ptr().cast::<__m128i>();
            for col in 0..8 {
                let mut a = _mm256_set_m128i(
                    _mm_load_si128(q128.add(col + 8)),
                    _mm_load_si128(q128.add(col)),
                );
                let mut b = _mm256_set_m128i(
                    _mm_load_si128(q128.add(col + 24)),
                    _mm_load_si128(q128.add(col + 16)),
                );
                let mut c = _mm256_set_m128i(
                    _mm_load_si128(q128.add(col + 40)),
                    _mm_load_si128(q128.add(col + 32)),
                );
                let mut d = _mm256_set_m128i(
                    _mm_load_si128(q128.add(col + 56)),
                    _mm_load_si128(q128.add(col + 48)),
                );

                blamka_round_avx2(&mut a, &mut b, &mut c, &mut d, ror16, ror24);

                _mm_store_si128(q128.add(col), _mm256_castsi256_si128(a));
                _mm_store_si128(q128.add(col + 8), _mm256_extracti128_si256::<1>(a));
                _mm_store_si128(q128.add(col + 16), _mm256_castsi256_si128(b));
                _mm_store_si128(q128.add(col + 24), _mm256_extracti128_si256::<1>(b));
                _mm_store_si128(q128.add(col + 32), _mm256_castsi256_si128(c));
                _mm_store_si128(q128.add(col + 40), _mm256_extracti128_si256::<1>(c));
                _mm_store_si128(q128.add(col + 48), _mm256_castsi256_si128(d));
                _mm_store_si128(q128.add(col + 56), _mm256_extracti128_si256::<1>(d));
            }

            let dst_ptr = dst.as_mut_ptr().cast::<__m256i>();
            if xor_dst {
                for i in 0..32 {
                    let res = _mm256_xor_si256(
                        _mm256_xor_si256(
                            _mm256_load_si256(q_ptr.add(i)),
                            _mm256_load_si256(r_ptr.add(i)),
                        ),
                        _mm256_load_si256(dst_ptr.add(i)),
                    );
                    _mm256_store_si256(dst_ptr.add(i), res);
                }
            } else {
                for i in 0..32 {
                    let res = _mm256_xor_si256(
                        _mm256_load_si256(q_ptr.add(i)),
                        _mm256_load_si256(r_ptr.add(i)),
                    );
                    _mm256_store_si256(dst_ptr.add(i), res);
                }
            }
        }
    }

    // ========================================================================
    // Argon2 segment / memory orchestration (monomorphized per target ISA)
    // ========================================================================

    #[derive(Clone, Copy)]
    struct SharedMemory {
        ptr: *mut Argon2Block,
        block_count: usize,
        lane_length: usize,
        lanes: usize,
        segment_length: usize,
        iterations: usize,
    }

    // SAFETY: Argon2 guarantees in RFC 9106 Section 3.4 that within a single pass and slice,
    // lane workers write only to distinct `(lane, slice)` segments and only read previously finalized
    // segments or already-computed blocks in their own `(lane, slice)` segment.
    unsafe impl Send for SharedMemory {}
    // SAFETY: Same disjoint-segment guarantee as above.
    unsafe impl Sync for SharedMemory {}

    macro_rules! define_fill_segment {
        ($(#[$meta:meta])* $fn_name:ident, $compress:path) => {
            $(#[$meta])*
            unsafe fn $fn_name(
                mem: SharedMemory,
                alg: Algorithm,
                pass: usize,
                slice: usize,
                lane: usize,
            ) {
                let data_independent_addressing = alg == Algorithm::Argon2i
                    || (alg == Algorithm::Argon2id && pass == 0 && slice < SYNC_POINTS / 2);

                let mut address_block = AlignedU64Block::ZERO;
                let mut input_block = AlignedU64Block::ZERO;
                let zero_block = AlignedU64Block::ZERO;

                if data_independent_addressing {
                    input_block.0[..6].copy_from_slice(&[
                        pass as u64,
                        lane as u64,
                        slice as u64,
                        mem.block_count as u64,
                        mem.iterations as u64,
                        alg as u64,
                    ]);
                }

                let first_block = if pass == 0 && slice == 0 {
                    if data_independent_addressing {
                        input_block.0[6] += 1;
                        // SAFETY: Caller verified target ISA and aligned `[u64; 128]` blocks.
                        unsafe {
                            $compress(&zero_block.0, &input_block.0, &mut address_block.0, false);
                            let tmp = address_block;
                            $compress(&zero_block.0, &tmp.0, &mut address_block.0, false);
                        }
                    }
                    2
                } else {
                    0
                };

                let base_index = lane * mem.lane_length + slice * mem.segment_length;
                let mut prev_index = if slice == 0 && first_block == 0 {
                    base_index + mem.lane_length - 1
                } else {
                    base_index + first_block - 1
                };

                let xor_dst = pass > 0;
                for block in first_block..mem.segment_length {
                    let cur_index = base_index + block;
                    let rand = if data_independent_addressing {
                        let address_index = block % ADDRESSES_IN_BLOCK;
                        if address_index == 0 {
                            input_block.0[6] += 1;
                            // SAFETY: Caller verified target ISA and aligned `[u64; 128]` blocks.
                            unsafe {
                                $compress(&zero_block.0, &input_block.0, &mut address_block.0, false);
                                let tmp = address_block;
                                $compress(&zero_block.0, &tmp.0, &mut address_block.0, false);
                            }
                        }
                        address_block.0[address_index]
                    } else {
                        // SAFETY: `prev_index` is in `0..mem.block_count` and belongs to this lane.
                        unsafe { block_as_u64(&*mem.ptr.add(prev_index))[0] }
                    };

                    let ref_lane = if pass == 0 && slice == 0 {
                        lane
                    } else {
                        (rand >> 32) as usize % mem.lanes
                    };

                    let reference_area_size = if pass == 0 {
                        if slice == 0 {
                            block - 1
                        } else if ref_lane == lane {
                            slice * mem.segment_length + block - 1
                        } else {
                            slice * mem.segment_length - if block == 0 { 1 } else { 0 }
                        }
                    } else if ref_lane == lane {
                        mem.lane_length - mem.segment_length + block - 1
                    } else {
                        mem.lane_length - mem.segment_length - if block == 0 { 1 } else { 0 }
                    };

                    let mut map = rand & 0xFFFF_FFFF;
                    map = (map * map) >> 32;
                    let relative_position = reference_area_size
                        - 1
                        - ((reference_area_size as u64 * map) >> 32) as usize;

                    let start_position = if pass != 0 && slice != SYNC_POINTS - 1 {
                        (slice + 1) * mem.segment_length
                    } else {
                        0
                    };
                    let lane_index = (start_position + relative_position) % mem.lane_length;
                    let ref_index = ref_lane * mem.lane_length + lane_index;

                    // SAFETY: `prev_index`, `ref_index`, and `cur_index` are strictly within
                    // `0..mem.block_count`; `cur_index` belongs exclusively to this lane segment.
                    unsafe {
                        let prev_blk = block_as_u64(&*mem.ptr.add(prev_index));
                        let ref_blk = block_as_u64(&*mem.ptr.add(ref_index));
                        let dst_blk = block_as_u64_mut(&mut *mem.ptr.add(cur_index));
                        $compress(prev_blk, ref_blk, dst_blk, xor_dst);
                    }

                    prev_index = cur_index;
                }
            }
        };
    }

    define_fill_segment!(
        #[target_feature(enable = "avx512f")]
        fill_segment_avx512,
        compress_block_avx512
    );

    define_fill_segment!(
        #[target_feature(enable = "avx2")]
        fill_segment_avx2,
        compress_block_avx2
    );

    pub fn is_available() -> bool {
        is_x86_feature_detected!("avx512f") || is_x86_feature_detected!("avx2")
    }

    pub fn hash_password_into_with_memory(
        alg: Algorithm,
        params: &Params,
        pwd: &[u8],
        salt: &[u8],
        out: &mut [u8],
        memory: &mut [Argon2Block],
    ) -> Result<(), &'static str> {
        let use_avx512 = is_x86_feature_detected!("avx512f");
        if !use_avx512 && !is_x86_feature_detected!("avx2") {
            return Err("no AVX-512F/AVX2 support");
        }

        let expected_out = params.output_len().unwrap_or(Params::DEFAULT_OUTPUT_LEN);
        if out.len() < expected_out.min(Params::MIN_OUTPUT_LEN)
            || out.len() > Params::MAX_OUTPUT_LEN
        {
            return Err("invalid argon2 output length");
        }
        if params.output_len().is_some_and(|l| out.len() != l) {
            return Err("argon2 output buffer length mismatch");
        }
        if salt.len() < argon2::MIN_SALT_LEN {
            return Err("argon2 salt too short");
        }

        let alg_id = algorithm_id(alg)?;
        let block_count = params.block_count();
        let memory = memory
            .get_mut(..block_count)
            .ok_or("argon2 scratch memory too small")?;

        let lanes = params.p_cost() as usize;
        let segment_length = block_count / (lanes * SYNC_POINTS);
        let lane_length = segment_length * SYNC_POINTS;
        let iterations = params.t_cost() as usize;

        let mut h0 = initial_hash(alg_id, params, pwd, salt, out.len())?;

        for (lane_idx, lane) in memory.chunks_exact_mut(lane_length).enumerate() {
            for (idx, block) in lane[..2].iter_mut().enumerate() {
                let i_le = (idx as u32).to_le_bytes();
                let l_le = (lane_idx as u32).to_le_bytes();
                let mut hash = [0u8; Argon2Block::SIZE];
                blake2b_long(&[&h0, &i_le, &l_le], &mut hash)?;
                let words = block_as_u64_mut(block);
                for (word, chunk) in words.iter_mut().zip(hash.as_chunks::<8>().0.iter()) {
                    *word = u64::from_le_bytes(*chunk);
                }
                hash.fill(0);
            }
        }
        h0.fill(0);

        let shared = SharedMemory {
            ptr: memory.as_mut_ptr(),
            block_count,
            lane_length,
            lanes,
            segment_length,
            iterations,
        };

        for pass in 0..iterations {
            for slice in 0..SYNC_POINTS {
                #[cfg(feature = "parallel")]
                if lanes > 1 {
                    (0..lanes).into_par_iter().for_each(|lane| unsafe {
                        if use_avx512 {
                            fill_segment_avx512(shared, alg, pass, slice, lane);
                        } else {
                            fill_segment_avx2(shared, alg, pass, slice, lane);
                        }
                    });
                    continue;
                }
                for lane in 0..lanes {
                    // SAFETY: Sequential execution over disjoint segments in slice with verified ISA.
                    unsafe {
                        if use_avx512 {
                            fill_segment_avx512(shared, alg, pass, slice, lane);
                        } else {
                            fill_segment_avx2(shared, alg, pass, slice, lane);
                        }
                    }
                }
            }
        }

        let mut blockhash = *block_as_u64(&memory[lane_length - 1]);
        for l in 1..lanes {
            let last = block_as_u64(&memory[l * lane_length + lane_length - 1]);
            for (dst, src) in blockhash.iter_mut().zip(last.iter()) {
                *dst ^= *src;
            }
        }

        let mut blockhash_bytes = [0u8; Argon2Block::SIZE];
        for (chunk, word) in blockhash_bytes
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(blockhash.iter())
        {
            *chunk = word.to_le_bytes();
        }
        blake2b_long(&[&blockhash_bytes], out)?;
        blockhash.fill(0);
        blockhash_bytes.fill(0);
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use argon2::{Argon2, Version};

        /// Pure-scalar lane-by-lane simulator executing the exact ZMM data layout and
        /// `_mm512_permutex_epi64` / `_mm512_permutex2var_epi64` / `_mm512_shuffle_i64x2`
        /// shuffle permutations used by `compress_block_avx512`, so correctness is verified
        /// even on hosts without AVX-512F silicon.
        fn sim_g(a: &mut [u64; 8], b: &mut [u64; 8], c: &mut [u64; 8], d: &mut [u64; 8]) {
            for lane in 0..8 {
                let mut va = a[lane];
                let mut vb = b[lane];
                let mut vc = c[lane];
                let mut vd = d[lane];

                let f = |x: u64, y: u64| -> u64 {
                    x.wrapping_add(y)
                        .wrapping_add(2u64.wrapping_mul((x & 0xFFFF_FFFF) * (y & 0xFFFF_FFFF)))
                };

                va = f(va, vb);
                vd = (vd ^ va).rotate_right(32);
                vc = f(vc, vd);
                vb = (vb ^ vc).rotate_right(24);
                va = f(va, vb);
                vd = (vd ^ va).rotate_right(16);
                vc = f(vc, vd);
                vb = (vb ^ vc).rotate_right(63);

                a[lane] = va;
                b[lane] = vb;
                c[lane] = vc;
                d[lane] = vd;
            }
        }

        fn sim_permutex_epi64(v: [u64; 8], imm: u8) -> [u64; 8] {
            let mut out = [0u64; 8];
            for i in 0..4 {
                let sel = ((imm >> (i * 2)) & 3) as usize;
                out[i] = v[sel];
                out[4 + i] = v[4 + sel];
            }
            out
        }

        fn sim_shuffle_i64x2(a: [u64; 8], b: [u64; 8], imm: u8) -> [u64; 8] {
            let mut out = [0u64; 8];
            for chunk in 0..2 {
                let sel = ((imm >> (chunk * 2)) & 3) as usize;
                out[chunk * 2] = a[sel * 2];
                out[chunk * 2 + 1] = a[sel * 2 + 1];
            }
            for chunk in 2..4 {
                let sel = ((imm >> (chunk * 2)) & 3) as usize;
                out[chunk * 2] = b[sel * 2];
                out[chunk * 2 + 1] = b[sel * 2 + 1];
            }
            out
        }

        fn sim_permutex2var_epi64(a: [u64; 8], idx: &[i64; 8], b: [u64; 8]) -> [u64; 8] {
            let mut out = [0u64; 8];
            for (dst, &sel) in out.iter_mut().zip(idx.iter()) {
                let s = sel as usize;
                *dst = if s < 8 { a[s] } else { b[s - 8] };
            }
            out
        }

        fn sim_blamka_round(
            a: &mut [u64; 8],
            b: &mut [u64; 8],
            c: &mut [u64; 8],
            d: &mut [u64; 8],
        ) {
            sim_g(a, b, c, d);
            *b = sim_permutex_epi64(*b, 0x39);
            *c = sim_permutex_epi64(*c, 0x4E);
            *d = sim_permutex_epi64(*d, 0x93);
            sim_g(a, b, c, d);
            *b = sim_permutex_epi64(*b, 0x93);
            *c = sim_permutex_epi64(*c, 0x4E);
            *d = sim_permutex_epi64(*d, 0x39);
        }

        fn compress_block_avx512_simulator(
            prev: &[u64; BLOCK_WORDS],
            ref_blk: &[u64; BLOCK_WORDS],
            dst: &mut [u64; BLOCK_WORDS],
            xor_dst: bool,
        ) {
            let mut r = [[0u64; 8]; 16];
            let mut q = [[0u64; 8]; 16];
            for i in 0..16 {
                for lane in 0..8 {
                    r[i][lane] = prev[i * 8 + lane] ^ ref_blk[i * 8 + lane];
                }
            }

            for pair in 0..4 {
                let base = pair * 4;
                let l0 = r[base];
                let h0 = r[base + 1];
                let l1 = r[base + 2];
                let h1 = r[base + 3];

                let mut a = sim_shuffle_i64x2(l0, l1, 0x44);
                let mut b = sim_shuffle_i64x2(l0, l1, 0xEE);
                let mut c = sim_shuffle_i64x2(h0, h1, 0x44);
                let mut d = sim_shuffle_i64x2(h0, h1, 0xEE);

                sim_blamka_round(&mut a, &mut b, &mut c, &mut d);

                q[base] = sim_shuffle_i64x2(a, b, 0x44);
                q[base + 1] = sim_shuffle_i64x2(c, d, 0x44);
                q[base + 2] = sim_shuffle_i64x2(a, b, 0xEE);
                q[base + 3] = sim_shuffle_i64x2(c, d, 0xEE);
            }

            for o in 0..2 {
                let mut a01 = sim_permutex2var_epi64(q[o], &COL_IDX_LO, q[o + 2]);
                let mut b01 = sim_permutex2var_epi64(q[o + 4], &COL_IDX_LO, q[o + 6]);
                let mut c01 = sim_permutex2var_epi64(q[o + 8], &COL_IDX_LO, q[o + 10]);
                let mut d01 = sim_permutex2var_epi64(q[o + 12], &COL_IDX_LO, q[o + 14]);
                sim_blamka_round(&mut a01, &mut b01, &mut c01, &mut d01);

                let mut a23 = sim_permutex2var_epi64(q[o], &COL_IDX_HI, q[o + 2]);
                let mut b23 = sim_permutex2var_epi64(q[o + 4], &COL_IDX_HI, q[o + 6]);
                let mut c23 = sim_permutex2var_epi64(q[o + 8], &COL_IDX_HI, q[o + 10]);
                let mut d23 = sim_permutex2var_epi64(q[o + 12], &COL_IDX_HI, q[o + 14]);
                sim_blamka_round(&mut a23, &mut b23, &mut c23, &mut d23);

                q[o] = sim_permutex2var_epi64(a01, &COL_INV_LO, a23);
                q[o + 2] = sim_permutex2var_epi64(a01, &COL_INV_HI, a23);
                q[o + 4] = sim_permutex2var_epi64(b01, &COL_INV_LO, b23);
                q[o + 6] = sim_permutex2var_epi64(b01, &COL_INV_HI, b23);
                q[o + 8] = sim_permutex2var_epi64(c01, &COL_INV_LO, c23);
                q[o + 10] = sim_permutex2var_epi64(c01, &COL_INV_HI, c23);
                q[o + 12] = sim_permutex2var_epi64(d01, &COL_INV_LO, d23);
                q[o + 14] = sim_permutex2var_epi64(d01, &COL_INV_HI, d23);
            }

            for i in 0..16 {
                for lane in 0..8 {
                    let res = q[i][lane] ^ r[i][lane];
                    if xor_dst {
                        dst[i * 8 + lane] ^= res;
                    } else {
                        dst[i * 8 + lane] = res;
                    }
                }
            }
        }

        define_fill_segment!(
            #[allow(unused_unsafe)]
            fill_segment_sim,
            compress_block_avx512_simulator
        );

        #[test]
        fn avx512_simulator_matches_reference_argon2() {
            let params = Params::new(64, 2, 2, Some(64)).unwrap();
            let pwd = b"correct horse battery staple";
            let salt = b"saltsaltsaltsalt1234567890123456";
            for alg in [Algorithm::Argon2id, Algorithm::Argon2i] {
                let mut expected = [0u8; 64];
                let mut ref_mem = vec![Argon2Block::new(); params.block_count()];
                Argon2::new(alg, Version::V0x13, params.clone())
                    .hash_password_into_with_memory(pwd, salt, &mut expected, &mut ref_mem)
                    .unwrap();

                let mut sim_mem = vec![Argon2Block::new(); params.block_count()];
                let alg_id = algorithm_id(alg).unwrap();
                let h0 = initial_hash(alg_id, &params, pwd, salt, 64).unwrap();
                let lanes = params.p_cost() as usize;
                let segment_length = params.block_count() / (lanes * SYNC_POINTS);
                let lane_length = segment_length * SYNC_POINTS;
                for (lane_idx, lane) in sim_mem.chunks_exact_mut(lane_length).enumerate() {
                    for (idx, block) in lane[..2].iter_mut().enumerate() {
                        let mut hash = [0u8; Argon2Block::SIZE];
                        blake2b_long(
                            &[
                                &h0,
                                &(idx as u32).to_le_bytes(),
                                &(lane_idx as u32).to_le_bytes(),
                            ],
                            &mut hash,
                        )
                        .unwrap();
                        let words = block_as_u64_mut(block);
                        for (word, chunk) in words.iter_mut().zip(hash.as_chunks::<8>().0.iter()) {
                            *word = u64::from_le_bytes(*chunk);
                        }
                    }
                }
                let shared = SharedMemory {
                    ptr: sim_mem.as_mut_ptr(),
                    block_count: params.block_count(),
                    lane_length,
                    lanes,
                    segment_length,
                    iterations: params.t_cost() as usize,
                };
                for pass in 0..params.t_cost() as usize {
                    for slice in 0..SYNC_POINTS {
                        for lane in 0..lanes {
                            unsafe {
                                fill_segment_sim(shared, alg, pass, slice, lane);
                            }
                        }
                    }
                }
                let mut blockhash = *block_as_u64(&sim_mem[lane_length - 1]);
                for l in 1..lanes {
                    let last = block_as_u64(&sim_mem[l * lane_length + lane_length - 1]);
                    for (dst, src) in blockhash.iter_mut().zip(last.iter()) {
                        *dst ^= *src;
                    }
                }
                let mut blockhash_bytes = [0u8; Argon2Block::SIZE];
                for (chunk, word) in blockhash_bytes
                    .as_chunks_mut::<8>()
                    .0
                    .iter_mut()
                    .zip(blockhash.iter())
                {
                    *chunk = word.to_le_bytes();
                }
                let mut actual = [0u8; 64];
                blake2b_long(&[&blockhash_bytes], &mut actual).unwrap();
                assert_eq!(actual, expected, "AVX-512 simulator mismatch for {alg:?}");
            }
        }

        #[test]
        fn simd_argon2_matches_reference_crate_across_params() {
            if !is_available() {
                return;
            }
            let pwd = b"rooster-argon2-simd-test-passphrase";
            let salt = b"0123456789abcdef0123456789abcdef";

            for alg in [Algorithm::Argon2id, Algorithm::Argon2i] {
                for (m, t, p, out_len) in [
                    (32, 1, 1, 32),
                    (64, 2, 2, 64),
                    (128, 3, 4, 32),
                    (256, 2, 2, 64),
                ] {
                    let params = Params::new(m, t, p, Some(out_len)).unwrap();
                    let mut ref_mem = vec![Argon2Block::new(); params.block_count()];
                    let mut simd_mem = vec![Argon2Block::new(); params.block_count()];

                    let mut expected = vec![0u8; out_len];
                    Argon2::new(alg, Version::V0x13, params.clone())
                        .hash_password_into_with_memory(pwd, salt, &mut expected, &mut ref_mem)
                        .unwrap();

                    let mut actual = vec![0u8; out_len];
                    hash_password_into_with_memory(
                        alg,
                        &params,
                        pwd,
                        salt,
                        &mut actual,
                        &mut simd_mem,
                    )
                    .unwrap();

                    assert_eq!(
                        actual, expected,
                        "SIMD Argon2 mismatch for {alg:?} m={m} t={t} p={p} out_len={out_len}"
                    );
                }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub use x86::{hash_password_into_with_memory, is_available};
