namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;

internal partial class ReedMuller {
	/// <summary>
	/// RM.Encode of the HQC specification (2026-10-12, Section 3.5.3): the 128-bit RM(1,7) codeword is the
	/// message bits times rm_generator_matrix, held here as four 32-bit words. Message bit 7 selects the
	/// all-ones row, bits 0-4 the rows 0x55.., 0x33.., 0x0f.., 0xff00.., 0xffff0000 and bits 5 and 6 the
	/// word-selecting rows, with bit i of a codeword byte read as ByteToBit(byte, 7 - i) - so, relative to
	/// the 2025-08-22 specification, the bits of every codeword byte are in the reverse order.
	/// </summary>
	internal static void EncodeSub(int[] @out, int m) {
		int word1 = Bit0Mask(m >> 7);
		word1 ^= Bit0Mask(m) & 0x55555555;
		word1 ^= Bit0Mask(m >> 1) & 0x33333333;
		word1 ^= Bit0Mask(m >> 2) & 0x0f0f0f0f;
		word1 ^= Bit0Mask(m >> 3) & unchecked((int)0xff00ff00);
		word1 ^= Bit0Mask(m >> 4) & unchecked((int)0xffff0000);
		@out[0] = word1;
		word1 ^= Bit0Mask(m >> 5);
		@out[1] = word1;
		word1 ^= Bit0Mask(m >> 6);
		@out[3] = word1;
		word1 ^= Bit0Mask(m >> 5);
		@out[2] = word1;
	}

	private static void HadamardTransform(int[] src, int[] dst) {
		for (int i = 0; i < 7; i++) {
			for (int j = 0; j < 64; j++) {
				int u = src[2 * j];
				int v = src[2 * j + 1];
				dst[j] = u + v;
				dst[j + 64] = u - v;
			}
			// Swap
			int[] tmp = src;
			src = dst;
			dst = tmp;
		}
	}

	/// <summary>
	/// dRM.Decode.ExpandAndSum: bit_sums[8j + k] counts, over the rm_multiplicity copies, ByteToBit(byte j, 7 - k),
	/// hence the <c>^ 7</c> on the bit index within each byte of the 32-bit words.
	/// </summary>
	private static void ExpandThenSum(int[] desCode, int[] byteCodewords, int off, int mulParam) {
		int @base = off * 4;
		for (int i = 0; i < 4; i++) {
			int t = byteCodewords[@base + i];
			int destBase = i * 32;
			for (int j = 0; j < 32; j++) {
				desCode[destBase + j] = (t >> (j ^ 7)) & 1;
			}
		}
		for (int i = 1; i < mulParam; i++) {
			int srcBase = @base + i * 4;
			for (int j = 0; j < 4; j++) {
				int t = byteCodewords[srcBase + j];
				int destBase = j * 32;
				for (int k = 0; k < 32; k++) {
					desCode[destBase + k] += (t >> (k ^ 7)) & 1;
				}
			}
		}
	}

	private static int FindPeaks(int[] input) {
		int peakAbsVal = 0;
		int peakVal = 0;
		int peakPos = 0;
		for (int i = 0; i < 128; i++) {
			int t = input[i];
			int posMask = t > 0 ? -1 : 0;
			int abs = (posMask & t) | (~posMask & -t);
			peakVal = abs > peakAbsVal ? t : peakVal;
			peakPos = abs > peakAbsVal ? i : peakPos;
			peakAbsVal = JavaMath.Max(abs, peakAbsVal);
		}
		int tmp = peakVal > 0 ? 1 : 0;
		peakPos |= 128 * tmp;
		return peakPos;
	}

	private static int Bit0Mask(int b) {
		return -(b & 1);
	}

	public static void Encode(long[] codeword, byte[] m, int n1, int mulParam) {
		int[] word32 = new int[4];
		int outOff = 0;
		for (int i = 0; i < n1; i++) {
			EncodeSub(word32, (sbyte)m[i]);
			long lo = (word32[0] & 0xFFFFFFFFL) | ((long)word32[1] << 32);
			long hi = (word32[2] & 0xFFFFFFFFL) | ((long)word32[3] << 32);
			for (int j = 0; j < mulParam; j++) {
				codeword[outOff] = lo;
				codeword[outOff + 1] = hi;
				outOff += 2;
			}
		}
	}

	public static void Decode(byte[] m, long[] codeword, int n1, int mulParam) {
		int[] byteCodeWords = new int[codeword.Length * 2];
		Utils.FromLongArrayToByte32Array(byteCodeWords, codeword);
		int[] expandedCodeword = new int[128];
		int[] tmp = new int[128];
		for (int i = 0; i < n1; i++) {
			ExpandThenSum(expandedCodeword, byteCodeWords, i * mulParam, mulParam);
			HadamardTransform(expandedCodeword, tmp);
			tmp[0] -= 64 * mulParam;
			m[i] = (byte)FindPeaks(tmp);
		}
	}
}
