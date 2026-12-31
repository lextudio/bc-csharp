namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using Gf16 = Org.BouncyCastle.Math.Raw.Gf16;

internal partial class Gf16Utils {
	internal const long NIBBLE_MASK_MSB = 0x7777777777777777L;

	internal const long MASK_MSB = unchecked((long)0x8888888888888888UL);

	internal const long MASK_LSB = 0x1111111111111111L;

	internal const long NIBBLE_MASK_LSB = ~MASK_LSB;

	/// <summary>
	/// Bit <c>bit</c> of a GF(16) scalar broadcast to all sixty-four, 0 or -1, which is the form
	/// <see cref="Gf16.MulAddStep16"/> takes its four multiplier bits in.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Every kernel below computes four of these for each scalar it is given and then runs a limb
	/// loop over them, so all sixteen sets in this file are loop-invariant and none of this sits on
	/// a hot path; what the method is for is saying the shift distance once per mask rather than
	/// sixteen times over, the hand-written 0, 1, 2 and 3 of a written-out set being the one thing
	/// in it that a typo gets wrong without changing anything's shape.
	/// </para><para>
	/// A scalar reaches here as a byte widened to an int and so possibly sign-extended, which does
	/// not matter: only bits 0 to 3 are ever asked for, and widening leaves those alone. The
	/// masking to thirty-two bits these sets used to open with was a no-op for the same reason.</para>
	/// </remarks>
	private static long Mask(int b, int bit) {
		return -((b >>> bit) & 1L);
	}

	/// <summary>
	/// Multiplies each limb of a GF(16) vector (subarray of 'in') by the GF(16) element 'b'
	/// and XORs the result into the corresponding subarray of acc.
	/// </summary>
	/// <param name="mVecLimbs">
	/// the number of limbs to walk: one m-vector's worth for most callers, a
	///                  whole run of them for a caller that has a run
	/// </param>
	/// <param name="in">the input long array containing the vector; the vector starts at index inOffset</param>
	/// <param name="inOffset">the starting index in 'in'</param>
	/// <param name="b">the GF(16) element (0-255) to multiply by</param>
	/// <param name="acc">the accumulator long array; the target vector starts at index accOffset</param>
	/// <param name="accOffset">the starting index in 'acc'</param>
	/// <remarks>
	/// <para>
	/// The body is limb-wise and knows nothing of where one m-vector ends and the next begins, so
	/// a caller holding a run of consecutive m-vectors hands over the whole run's length rather
	/// than calling this once a vector, and gets the scalar's four masks computed once for the
	/// run instead of once a vector. <c>mulAddStridedMatXMMat</c> and MayoSigner.addRowToM are
	/// those callers. So the trip count spans four to ten limbs at the short call sites -
	/// <c>mVecLimbs</c> in the m-vector kernels, and a packed row of the linear system,
	/// <c>(k * o + 1 + 15) / 16</c>, in the solver - and forty to a hundred and eight at those
	/// two.
	/// </para><para>
	/// That span used to be served by two methods with this same body, this one and an
	/// <c>mVecRowMulAdd</c> for the long callers, on a measurement that put signing 1.0 to 1.6
	/// per cent worse on MAYO-3 and 0.7 to 0.9 on MAYO-5 while they were one method. It does not
	/// reproduce on this tree, which has gained the <c>mVecMulAdd2</c> fan-out family and the
	/// flat form of <c>mulAddStridedMatXMMat</c> since. Eleven JVMs a cell over all twelve
	/// parameter-set and operation cells, arms interleaved, puts the medians from 0.4 per cent
	/// below the split form to 1.4 above it, in both directions, on no consistent set, and every
	/// one of them inside its own cell's run-to-run spread, those spreads running from 1.8 per
	/// cent to 25.9. Fifteen a cell over the four signing cells alone, which is where the earlier
	/// loss was, agrees and comes out the other side of zero on the set it was largest for: MAYO-3
	/// signing 0.87 per cent the merged way and MAYO-5 0.22 the split way, in cells whose own
	/// spreads are 1.9 and 2.5. Two loops with the same body compile to the same code, which is
	/// what both sweeps say; this note is what the second copy is kept at, so that the two are not
	/// split apart again on a measurement that has now been taken three times.</para>
	/// </remarks>
	internal static void MVecMulAdd(int mVecLimbs, long[] @in, int inOffset, int b, long[] acc, int accOffset) {
		// scalar-bit masks hoisted out of the limb loop; the per-limb step is the constant-time GF16.mulAddStep16
		long m0 = Mask(b, 0);
		long m1 = Mask(b, 1);
		long m2 = Mask(b, 2);
		long m3 = Mask(b, 3);
		for (int i = 0; i < mVecLimbs; i++) {
			acc[accOffset++] ^= Gf16.MulAddStep16(@in[inOffset++], m0, m1, m2, m3);
		}
	}

	/// <summary>
	/// Weights one m-vector by two GF(16) elements at once, into two places in the same
	/// accumulator: acc(acc0) += in(inOff) * b0 and acc(acc1) += in(inOff) * b1, with the vector's
	/// limbs read once for both rather than once for each.
	/// </summary>
	/// <param name="mVecLimbs">the number of limbs in the vector</param>
	/// <param name="in">the input long array containing the vector; the vector starts at inOff</param>
	/// <param name="inOff">the starting index in 'in'</param>
	/// <param name="b">the GF(16) scalars</param>
	/// <param name="bOff0">the index in 'b' of the element the first accumulation weights the vector by</param>
	/// <param name="bOff1">the index in 'b' of the element the second accumulation weights it by</param>
	/// <param name="acc">the accumulator long array, holding both target vectors</param>
	/// <param name="accOff0">the starting index in 'acc' of the first target vector</param>
	/// <param name="accOff1">the starting index in 'acc' of the second target vector</param>
	/// <remarks>
	/// <para>
	/// This is <c>mVecMulAdd</c> for a caller that has two scalars for one vector, which every
	/// kernel a signature spends its time in does: MayoSigner.pvRowOf weights an entry of P1 by
	/// each of the vinegar vectors, and <c>mulAddMVecRowXMat</c> and MayoSigner.addRowToM weight
	/// an m-vector by each column of O. The pair used to be two calls, which read the same limbs
	/// once per scalar and ran each multiply-accumulate as a chain of its own. The kernels now
	/// take <c>mVecMulAdd4x2</c>'s eight at a time and reach this one for what is left over.
	/// </para><para>
	/// Sharing the read is worth between 6% and 18% of a whole signature; sharing the arithmetic
	/// as well is worth nothing. A form that also takes the three GF(16) doublings of each limb
	/// once for both scalars, rather than once per scalar inside <see cref="Gf16.MulAddStep16"/>,
	/// measures level with this one on every parameter set over seven JVMs a cell: it saves
	/// fifteen operations per limb of the pair and gives back the second independent chain that
	/// having two scalars in one loop provides.</para>
	/// </remarks>
	internal static void MVecMulAdd2(int mVecLimbs, long[] @in, int inOff, byte[] b, int bOff0, int bOff1, long[] acc, int accOff0, int accOff1) {
		// one mask set per scalar, hoisted as in mVecMulAdd
		int t0 = (sbyte)b[bOff0];
		long a0 = Mask(t0, 0);
		long a1 = Mask(t0, 1);
		long a2 = Mask(t0, 2);
		long a3 = Mask(t0, 3);
		int t1 = (sbyte)b[bOff1];
		long c0 = Mask(t1, 0);
		long c1 = Mask(t1, 1);
		long c2 = Mask(t1, 2);
		long c3 = Mask(t1, 3);
		for (int i = 0; i < mVecLimbs; i++) {
			long x = @in[inOff + i];
			acc[accOff0 + i] ^= Gf16.MulAddStep16(x, a0, a1, a2, a3);
			acc[accOff1 + i] ^= Gf16.MulAddStep16(x, c0, c1, c2, c3);
		}
	}

	/// <summary>
	/// Weights one m-vector by four GF(16) elements at once, into four consecutive m-vectors of
	/// the accumulator, the vector's limbs read once for all four.
	/// </summary>
	/// <param name="mVecLimbs">the number of limbs in the vector</param>
	/// <param name="in">the input long array containing the vector; the vector starts at inOff</param>
	/// <param name="inOff">the starting index in 'in'</param>
	/// <param name="b">the GF(16) scalars</param>
	/// <param name="bOff">the index in 'b' of the first scalar</param>
	/// <param name="bStep">the distance in 'b' between consecutive scalars</param>
	/// <param name="acc">the accumulator long array, holding the four target vectors in sequence</param>
	/// <param name="accOff">the starting index in 'acc' of the first target vector</param>
	/// <remarks>
	/// This is <c>mVecMulAdd2</c> with four scalars rather than two, and the reason to go wider
	/// is what that method measured: a form of it that shares the three GF(16) doublings between
	/// the two scalars as well as the load saves fifteen operations per limb of the pair and
	/// measures level with it, so the independent multiply-accumulate chain given up in exchange
	/// is worth about that much. Four scalars in one limb loop run four such chains for the same
	/// operation count; what they cost is registers, sixteen broadcast masks live across the loop
	/// rather than eight.
	/// </remarks>
	internal static void MVecMulAdd4(int mVecLimbs, long[] @in, int inOff, byte[] b, int bOff, int bStep, long[] acc, int accOff) {
		int t0 = (sbyte)b[bOff];
		long a0 = Mask(t0, 0);
		long a1 = Mask(t0, 1);
		long a2 = Mask(t0, 2);
		long a3 = Mask(t0, 3);
		int t1 = (sbyte)b[bOff + bStep];
		long c0 = Mask(t1, 0);
		long c1 = Mask(t1, 1);
		long c2 = Mask(t1, 2);
		long c3 = Mask(t1, 3);
		int t2 = (sbyte)b[bOff + 2 * bStep];
		long e0 = Mask(t2, 0);
		long e1 = Mask(t2, 1);
		long e2 = Mask(t2, 2);
		long e3 = Mask(t2, 3);
		int t3 = (sbyte)b[bOff + 3 * bStep];
		long g0 = Mask(t3, 0);
		long g1 = Mask(t3, 1);
		long g2 = Mask(t3, 2);
		long g3 = Mask(t3, 3);
		for (int i = 0; i < mVecLimbs; i++) {
			long x = @in[inOff + i];
			acc[accOff + i] ^= Gf16.MulAddStep16(x, a0, a1, a2, a3);
			acc[accOff + mVecLimbs + i] ^= Gf16.MulAddStep16(x, c0, c1, c2, c3);
			acc[accOff + 2 * mVecLimbs + i] ^= Gf16.MulAddStep16(x, e0, e1, e2, e3);
			acc[accOff + 3 * mVecLimbs + i] ^= Gf16.MulAddStep16(x, g0, g1, g2, g3);
		}
	}

	/// <summary>
	/// <c>mVecMulAdd4</c> for a caller with two such runs of four for one m-vector, into two
	/// places in the accumulator: eight chains in the limb loop rather than four, and the limb
	/// read once for all eight. Two, four and eight were each measured against the width below
	/// it and each was faster on all four parameter sets, so what sets the width here is what the
	/// kernels have to give rather than the machine having stopped paying for chains: pvRowOf has
	/// k scalars for a vector, five to twelve, so eight is the last power of two it can fill; the
	/// pass MAYO-2 signs with has two runs of five, and fills it with four of each.
	/// Sixteen does fit O's eight to thirteen columns, and measured level with eight in the kernel
	/// the signer used to build L out of them - within 0.8% either way on all four parameter sets,
	/// inside their own run-to-run spreads - so eight is where the chains stop paying as well as
	/// where the kernels stop.
	/// </summary>
	/// <param name="mVecLimbs">the number of limbs in the vector</param>
	/// <param name="in">the input long array containing the vector; the vector starts at inOff</param>
	/// <param name="inOff">the starting index in 'in'</param>
	/// <param name="b">the GF(16) scalars</param>
	/// <param name="bOff0">the index in 'b' of the first run's first scalar</param>
	/// <param name="bOff1">the index in 'b' of the second run's first scalar</param>
	/// <param name="bStep">the distance in 'b' between consecutive scalars of a run</param>
	/// <param name="acc">the accumulator long array, holding both runs of four target vectors</param>
	/// <param name="accOff0">the starting index in 'acc' of the first run's first target vector</param>
	/// <param name="accOff1">the starting index in 'acc' of the second run's first target vector</param>
	/// <remarks>
	/// The width does not rest on the masks fitting in registers, and should not be narrowed on the
	/// assumption that it must: eight scalars keep thirty-two mask values live across the limb loop,
	/// more than the thirty-one general-purpose registers of the machine this was measured on, so
	/// some of them already spill where the width won. They are loop-invariant and each is read once
	/// per chain as an operand, so what reloads lands on a leaf of the dependency chain rather than
	/// on the chain itself - sixteen chains, whose sixty-four masks fit nowhere, still measured level
	/// rather than worse. Deleting a caller's widest loop drops it back to <c>mVecMulAdd4</c> with
	/// the rest of the cascade unchanged, should a narrower form ever be wanted.
	/// </remarks>
	internal static void MVecMulAdd4x2(int mVecLimbs, long[] @in, int inOff, byte[] b, int bOff0, int bOff1, int bStep, long[] acc, int accOff0, int accOff1) {
		int t0 = (sbyte)b[bOff0];
		long a0 = Mask(t0, 0);
		long a1 = Mask(t0, 1);
		long a2 = Mask(t0, 2);
		long a3 = Mask(t0, 3);
		int t1 = (sbyte)b[bOff0 + bStep];
		long c0 = Mask(t1, 0);
		long c1 = Mask(t1, 1);
		long c2 = Mask(t1, 2);
		long c3 = Mask(t1, 3);
		int t2 = (sbyte)b[bOff0 + 2 * bStep];
		long e0 = Mask(t2, 0);
		long e1 = Mask(t2, 1);
		long e2 = Mask(t2, 2);
		long e3 = Mask(t2, 3);
		int t3 = (sbyte)b[bOff0 + 3 * bStep];
		long g0 = Mask(t3, 0);
		long g1 = Mask(t3, 1);
		long g2 = Mask(t3, 2);
		long g3 = Mask(t3, 3);
		int t4 = (sbyte)b[bOff1];
		long p0 = Mask(t4, 0);
		long p1 = Mask(t4, 1);
		long p2 = Mask(t4, 2);
		long p3 = Mask(t4, 3);
		int t5 = (sbyte)b[bOff1 + bStep];
		long q0 = Mask(t5, 0);
		long q1 = Mask(t5, 1);
		long q2 = Mask(t5, 2);
		long q3 = Mask(t5, 3);
		int t6 = (sbyte)b[bOff1 + 2 * bStep];
		long u0 = Mask(t6, 0);
		long u1 = Mask(t6, 1);
		long u2 = Mask(t6, 2);
		long u3 = Mask(t6, 3);
		int t7 = (sbyte)b[bOff1 + 3 * bStep];
		long w0 = Mask(t7, 0);
		long w1 = Mask(t7, 1);
		long w2 = Mask(t7, 2);
		long w3 = Mask(t7, 3);
		for (int i = 0; i < mVecLimbs; i++) {
			long x = @in[inOff + i];
			acc[accOff0 + i] ^= Gf16.MulAddStep16(x, a0, a1, a2, a3);
			acc[accOff0 + mVecLimbs + i] ^= Gf16.MulAddStep16(x, c0, c1, c2, c3);
			acc[accOff0 + 2 * mVecLimbs + i] ^= Gf16.MulAddStep16(x, e0, e1, e2, e3);
			acc[accOff0 + 3 * mVecLimbs + i] ^= Gf16.MulAddStep16(x, g0, g1, g2, g3);
			acc[accOff1 + i] ^= Gf16.MulAddStep16(x, p0, p1, p2, p3);
			acc[accOff1 + mVecLimbs + i] ^= Gf16.MulAddStep16(x, q0, q1, q2, q3);
			acc[accOff1 + 2 * mVecLimbs + i] ^= Gf16.MulAddStep16(x, u0, u1, u2, u3);
			acc[accOff1 + 3 * mVecLimbs + i] ^= Gf16.MulAddStep16(x, w0, w1, w2, w3);
		}
	}

	/// <summary>
	/// One row of the upper triangle against the matching rows of a plain GF(16) matrix:
	/// acc(row accOff) += sum over c of bsRow[c] * mat(row matOff/matCols + c).
	/// </summary>
	/// <remarks>
	/// An entry of the triangle weights a whole row of <c>mat</c> into a whole row of the
	/// accumulator, so the inner loop has <c>matCols</c> scalars for the one m-vector it has
	/// loaded, and takes eight of them at a time - one <c>mVecMulAdd4x2</c> rather than eight of
	/// <c>mVecMulAdd</c> - falling to four, two and one for what eight does not divide. The
	/// caller's <c>matCols</c> is the oil count: MAYO-1's eight leaves nothing over, MAYO-5's
	/// twelve a four, MAYO-3's ten a pair, and MAYO-2's thirteen a four and a single.
	/// </remarks>
	internal static void MulAddMVecRowXMat(int mVecLimbs, long[] bsRow, int vecs, byte[] mat, int matOff, int matCols, long[] acc, int accOff) {
		int step4 = 4 * mVecLimbs;
		for (int c = 0, src = 0, mOff = matOff; c < vecs; c++, src += mVecLimbs, mOff += matCols) {
			int j = 0;
			int dst = accOff;
			for (; j + 7 < matCols; j += 8, dst += 2 * step4) {
				MVecMulAdd4x2(mVecLimbs, bsRow, src, mat, mOff + j, mOff + j + 4, 1, acc, dst, dst + step4);
			}
			for (; j + 3 < matCols; j += 4, dst += step4) {
				MVecMulAdd4(mVecLimbs, bsRow, src, mat, mOff + j, 1, acc, dst);
			}
			for (; j + 1 < matCols; j += 2, dst += 2 * mVecLimbs) {
				MVecMulAdd2(mVecLimbs, bsRow, src, mat, mOff + j, mOff + j + 1, acc, dst, dst + mVecLimbs);
			}
			if (j < matCols) {
				MVecMulAdd(mVecLimbs, bsRow, src, (sbyte)mat[mOff + j], acc, dst);
			}
		}
	}

	/// <summary>
	/// Multiplies a GF(16) matrix by a bit-sliced matrix and accumulates the result:
	/// acc(accRows x bsMatCols) += mat(accRows x inner) * bsMat(inner x bsMatCols), each entry of
	/// bsMat and of acc being an m-vector of mVecLimbs limbs.
	/// </summary>
	/// <param name="mVecLimbs">number of limbs per m-vector</param>
	/// <param name="mat">the scalar matrix as a flat byte[] array, stored row-major</param>
	/// <param name="matRowStep">the distance between consecutive rows of <c>mat</c> as read here</param>
	/// <param name="matColStep">the distance between consecutive columns of <c>mat</c> as read here</param>
	/// <param name="bsMat">the bit-sliced matrix as a flat long[] array, each entry mVecLimbs limbs</param>
	/// <param name="bsMatOff">the offset of the bit-sliced matrix within <c>bsMat</c></param>
	/// <param name="acc">the accumulator, (accRows x bsMatCols) m-vectors</param>
	/// <param name="accRows">the number of rows of the accumulator, <c>mat</c>'s row count as read here</param>
	/// <param name="inner">the contracted dimension, <c>mat</c>'s column count as read here</param>
	/// <param name="bsMatCols">the number of columns of the bit-sliced matrix, and so of the accumulator</param>
	/// <remarks>
	/// <para>
	/// The scalar operand is read through a stride pair rather than at a fixed row-major index,
	/// which is what lets one routine serve both of the reference implementation's forms:
	/// <c>(matCols, 1)</c> walks <c>mat</c> as it is stored, which is mul_add_mat_x_m_mat, and
	/// <c>(1, matCols)</c> walks its transpose without materialising one, which is
	/// mul_add_mat_trans_x_m_mat. In the transposed form the accumulator's rows are numbered by
	/// <c>mat</c>'s columns and the contraction runs over its rows, so the two dimension arguments
	/// exchange roles as well, and the bit-sliced matrix's column count is not free: it shares the
	/// accumulator's row stride. Both strides are loop-invariant, and one of the two is the
	/// constant 1 at every call site.
	/// </para><para>
	/// The bit-sliced operand, by contrast, is not strided at all, and that is what shapes the
	/// loop. For one column of <c>mat</c> the source is a single unbroken run of
	/// <c>bsMatCols * mVecLimbs</c> limbs, and the accumulator it lands in is another, so the
	/// reference implementation's innermost loop over <c>bsMatCols</c> is absent here: one
	/// <c>mVecMulAdd</c> over the whole run does what <c>bsMatCols</c> calls of it a
	/// column did, and computes the scalar's four masks once rather than once per
	/// column. Key generation is half a per cent to two per cent faster for it, signing level.
	/// </para><para>
	/// Widening the contracted dimension as well - several columns of <c>mat</c> weighting
	/// several runs into the one accumulator at a time - does not pay, which is worth recording
	/// because the direction <c>mVecMulAdd4x2</c> widens pays ten to twenty per cent a doubling.
	/// Four columns at a time measured within this machine's noise of the form above and eight
	/// measured worse, on all four parameter sets and in both callers. The two directions are not
	/// symmetric: a fanned-out group's chains end in as many accumulator slots and stay
	/// independent as far as the store, whereas a contracted group's chains all end in the same
	/// slot and are joined by a reduction the store waits on, so what the group saves in
	/// accumulator traffic - which is in the first-level cache either way - it gives back in
	/// dependency.</para>
	/// </remarks>
	internal static void MulAddStridedMatXMMat(int mVecLimbs, byte[] mat, int matRowStep, int matColStep, long[] bsMat, int bsMatOff, long[] acc, int accRows, int inner, int bsMatCols) {
		int multiply = mVecLimbs * bsMatCols;
		for (int r = 0, rmultiply = 0, rmatOff = 0; r < accRows; r++, rmultiply += multiply, rmatOff += matRowStep) {
			for (int c = 0, cmultiply = 0, cmatOff = rmatOff; c < inner; c++, cmultiply += multiply, cmatOff += matColStep) {
				MVecMulAdd(multiply, bsMat, cmultiply + bsMatOff, (sbyte)mat[cmatOff], acc, rmultiply);
			}
		}
	}

	internal static void MatMul(byte[] a, byte[] b, int bOff, byte[] c, int colrowAB, int rowA) {
		for (int i = 0, aRowStart = 0, cOff = 0; i < rowA; i++) {
			byte result = 0;
			for (int k = 0; k < colrowAB; k++) {
				result ^= Gf16.Mul(a[aRowStart++], b[bOff + k]);
			}
			c[cOff++] = result;
		}
	}
}
