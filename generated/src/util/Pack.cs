namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AsconDigest = Org.BouncyCastle.Crypto.Digests.AsconDigest;
using AsconEngine = Org.BouncyCastle.Crypto.Engines.AsconEngine;
using AsconXof = Org.BouncyCastle.Crypto.Digests.AsconXof;

/// <summary>Utility methods for converting byte arrays into ints and longs, and back again.</summary>
/// <remarks>
/// A copy of this class in src/main/jdk23 (META-INF/versions/23) differs only in longToLittleEndian(long, byte[], int);
/// keep the two in step.
/// </remarks>
public abstract partial class Pack {
	public static short BigEndianToShort(byte[] bs, int off) {
		int n = (bs[off] & 0xff) << 8;
		n |= (bs[++off] & 0xff);
		return (short)n;
	}

	public static int BigEndianToInt(byte[] bs, int off) {
		int n = (sbyte)bs[off] << 24;
		n |= (bs[++off] & 0xff) << 16;
		n |= (bs[++off] & 0xff) << 8;
		n |= (bs[++off] & 0xff);
		return n;
	}

	public static void BigEndianToInt(byte[] bs, int off, int[] ns) {
		for (int i = 0; i < ns.Length; ++i) {
			ns[i] = BigEndianToInt(bs, off);
			off += 4;
		}
	}

	public static void BigEndianToInt(byte[] bs, int off, int[] ns, int nsOff, int nsLen) {
		for (int i = 0; i < nsLen; ++i) {
			ns[nsOff + i] = BigEndianToInt(bs, off);
			off += 4;
		}
	}

	public static int BigEndianToInt_High(byte[] bs, int off, int len) {
		return BigEndianToInt_Low(bs, off, len) << ((4 - len) << 3);
	}

	public static int BigEndianToInt_Low(byte[] bs, int off, int len) {
		//        assert 1 <= len && len <= 4;
		int result = bs[off] & 0xFF;
		for (int i = 1; i < len; ++i) {
			result <<= 8;
			result |= bs[off + i] & 0xFF;
		}
		return result;
	}

	public static byte[] IntToBigEndian(int n) {
		byte[] bs = new byte[4];
		IntToBigEndian(n, bs, 0);
		return bs;
	}

	public static void IntToBigEndian(int n, byte[] bs) {
		bs[0] = (byte)(n >>> 24);
		bs[1] = (byte)(n >>> 16);
		bs[2] = (byte)(n >>> 8);
		bs[3] = (byte)n;
	}

	public static void IntToBigEndian(int n, byte[] bs, int off) {
		bs[off] = (byte)(n >>> 24);
		bs[++off] = (byte)(n >>> 16);
		bs[++off] = (byte)(n >>> 8);
		bs[++off] = (byte)n;
	}

	public static byte[] IntToBigEndian(int[] ns) {
		byte[] bs = new byte[4 * ns.Length];
		IntToBigEndian(ns, bs, 0);
		return bs;
	}

	public static void IntToBigEndian(int[] ns, byte[] bs, int off) {
		for (int i = 0; i < ns.Length; ++i) {
			IntToBigEndian(ns[i], bs, off);
			off += 4;
		}
	}

	public static void IntToBigEndian(int[] ns, int nsOff, int nsLen, byte[] bs, int bsOff) {
		for (int i = 0; i < nsLen; ++i) {
			IntToBigEndian(ns[nsOff + i], bs, bsOff);
			bsOff += 4;
		}
	}

	public static void IntToBigEndian_High(int n, byte[] bs, int off, int len) {
		//        assert 1 <= len && len <= 4;
		int pos = 24;
		bs[off] = (byte)(n >>> pos);
		for (int i = 1; i < len; ++i) {
			pos -= 8;
			bs[off + i] = (byte)(n >>> pos);
		}
	}

	public static void IntToBigEndian_Low(int n, byte[] bs, int off, int len) {
		IntToBigEndian_High(n << ((4 - len) << 3), bs, off, len);
	}

	public static long BigEndianToLong(byte[] bs, int off) {
		int hi = BigEndianToInt(bs, off);
		int lo = BigEndianToInt(bs, off + 4);
		return ((long)(hi & 0xffffffffL) << 32) | (long)(lo & 0xffffffffL);
	}

	public static void BigEndianToLong(byte[] bs, int off, long[] ns) {
		for (int i = 0; i < ns.Length; ++i) {
			ns[i] = BigEndianToLong(bs, off);
			off += 8;
		}
	}

	public static void BigEndianToLong(byte[] bs, int bsOff, long[] ns, int nsOff, int nsLen) {
		for (int i = 0; i < nsLen; ++i) {
			ns[nsOff + i] = BigEndianToLong(bs, bsOff);
			bsOff += 8;
		}
	}

	public static long BigEndianToLong_High(byte[] bs, int off, int len) {
		return BigEndianToLong_Low(bs, off, len) << ((8 - len) << 3);
	}

	/// <summary>
	/// Reads the <c>len</c> bytes at <c>bs[off]</c> as a big-endian value and returns it
	/// in the low <c>len</c> bytes of the result: a <c>len</c> of 3 returns what
	/// <see cref="Pack.BigEndianToLong"/> would return for those three bytes preceded by five
	/// zero ones.
	/// </summary>
	/// <remarks>
	/// It is the read side of <see cref="Pack.LongToBigEndian_Low"/> and carries the
	/// same unenforced 1..8 bound, for a related reason: the first byte is read ahead of the loop,
	/// so a <c>len</c> of 0 reads one byte anyway and returns it rather than returning zero,
	/// and a <c>len</c> above 8 goes on shifting and so yields the last eight bytes read
	/// rather than the first. The callers here are the XMSS ones reading back RFC 8391's
	/// toByte(x, y): the index field of a stored private key, in <c>XMSSPrivateKeyCodec</c>, which
	/// is the one codec both families' keys are decoded through, and the index field of an XMSS^MT
	/// signature in <c>XMSSMTSignature</c>. Each passes the constant 4 or ceil(h/8) for a height
	/// its parameter class holds to 2..62, so both are inside the bound already, as are the reads
	/// the package's own tests make with the same two lengths.
	/// </remarks>
	public static long BigEndianToLong_Low(byte[] bs, int off, int len) {
		//        assert 1 <= len && len <= 8;
		long result = bs[off] & 0xFFL;
		for (int i = 1; i < len; ++i) {
			result <<= 8;
			result |= bs[off + i] & 0xFFL;
		}
		return result;
	}

	public static byte[] LongToBigEndian(long n) {
		byte[] bs = new byte[8];
		LongToBigEndian(n, bs, 0);
		return bs;
	}

	public static void LongToBigEndian(long n, byte[] bs, int off) {
		// eight stores of the one long, which C2 merges into a single byte-swapped store on JDK 25 (JDK 23 does not)
		bs[off] = (byte)(n >>> 56);
		bs[++off] = (byte)(n >>> 48);
		bs[++off] = (byte)(n >>> 40);
		bs[++off] = (byte)(n >>> 32);
		bs[++off] = (byte)(n >>> 24);
		bs[++off] = (byte)(n >>> 16);
		bs[++off] = (byte)(n >>> 8);
		bs[++off] = (byte)n;
	}

	public static byte[] LongToBigEndian(long[] ns) {
		byte[] bs = new byte[8 * ns.Length];
		LongToBigEndian(ns, bs, 0);
		return bs;
	}

	public static void LongToBigEndian(long[] ns, byte[] bs, int off) {
		for (int i = 0; i < ns.Length; ++i) {
			LongToBigEndian(ns[i], bs, off);
			off += 8;
		}
	}

	public static void LongToBigEndian(long[] ns, int nsOff, int nsLen, byte[] bs, int bsOff) {
		for (int i = 0; i < nsLen; ++i) {
			LongToBigEndian(ns[nsOff + i], bs, bsOff);
			bsOff += 8;
		}
	}

	/// <summary>
	/// Writes the most significant <c>len</c> bytes of <c>n</c> to <c>bs</c> at
	/// <c>off</c>, in big-endian order: a <c>len</c> of 3 writes the three bytes
	/// <see cref="Pack.LongToBigEndian"/> would put at <c>bs[off]</c> to
	/// <c>bs[off + 2]</c>, and drops the other five.
	/// </summary>
	/// <remarks>
	/// <para>
	/// It is the write side of <see cref="Pack.BigEndianToLong_High"/>. The pair is shaped
	/// for the short final block of a big-endian sponge, where the bytes the block has occupy the
	/// top of the rate word and the remainder of that word is padding - so both conversions work
	/// against the high end of the word rather than the low one. The callers are the Ascon v1.2
	/// classes (<see cref="AsconEngine"/>,
	/// <see cref="AsconDigest"/>,
	/// <see cref="AsconXof"/>), all three now deprecated: final Ascon is
	/// little-endian and goes through <see cref="Pack.LongToLittleEndian_Low"/>.
	/// </para><para>
	/// <c>len</c> must be 1..8, and nothing enforces it. The first store sits ahead of the
	/// loop, so a <c>len</c> of 0 writes one byte anyway - <c>n</c>'s top one - and
	/// throws <c>ArrayIndexOutOfBoundsException</c> where the array has no room for it; and
	/// because Java takes a shift distance mod 64, a <c>len</c> above 8 wraps round and
	/// repeats <c>n</c>'s bytes rather than running to zero. Callers whose length can reach 0
	/// guard the call themselves.</para>
	/// </remarks>
	public static void LongToBigEndian_High(long n, byte[] bs, int off, int len) {
		//        assert 1 <= len && len <= 8;
		int pos = 56;
		bs[off] = (byte)(n >>> pos);
		for (int i = 1; i < len; ++i) {
			pos -= 8;
			bs[off + i] = (byte)(n >>> pos);
		}
	}

	/// <summary>
	/// Writes the least significant <c>len</c> bytes of <c>n</c> to <c>bs</c> at
	/// <c>off</c>, in big-endian order: a <c>len</c> of 3 writes the three bytes
	/// <see cref="Pack.LongToBigEndian"/> would put at <c>bs[off + 5]</c> to
	/// <c>bs[off + 7]</c>, and drops the other five.
	/// </summary>
	/// <remarks>
	/// It is <see cref="Pack.LongToBigEndian_High"/> applied to <c>n</c>
	/// shifted up past the bytes being dropped, the write side of
	/// <see cref="Pack.BigEndianToLong_Low"/>, and it carries the same unenforced 1..8
	/// bound for the same reason. It is the low-end counterpart of the _High pair the Ascon v1.2
	/// classes use; its callers here are the XMSS ones building RFC 8391's toByte(x, y), which pads
	/// left of the eight bytes rather than absorbing into the top of a word, so it wants the low
	/// end. Two of the five pass a length that is not a constant, and both are inside the bound
	/// because they say so: <c>XMSSUtil.toBytesBigEndian</c>, whose size is its caller's argument,
	/// and <c>XMSSEngine</c>'s H_msg key, whose length is the security parameter, each taking a
	/// min() with 8. The other three are inside it by construction - the index field of a stored
	/// private key in <c>XMSSPrivateKeyCodec</c> and of an XMSS^MT signature in
	/// <c>XMSSMTSignature</c>, both 4 or ceil(h/8), and <c>WOTSPlus</c>'s PRF index at the
	/// constant 8.
	/// </remarks>
	public static void LongToBigEndian_Low(long n, byte[] bs, int off, int len) {
		LongToBigEndian_High(n << ((8 - len) << 3), bs, off, len);
	}

	public static short LittleEndianToShort(byte[] bs, int off) {
		int n = bs[off] & 0xff;
		n |= (bs[++off] & 0xff) << 8;
		return (short)n;
	}

	public static void LittleEndianToShort(byte[] bs, int bOff, short[] ns) {
		for (int i = 0; i < ns.Length; ++i) {
			ns[i] = LittleEndianToShort(bs, bOff);
			bOff += 2;
		}
	}

	public static void LittleEndianToShort(byte[] bs, int bOff, short[] ns, int nOff, int count) {
		for (int i = 0; i < count; ++i) {
			ns[nOff + i] = LittleEndianToShort(bs, bOff);
			bOff += 2;
		}
	}

	public static short[] LittleEndianToShort(byte[] bs, int off, int count) {
		short[] ns = new short[count];
		LittleEndianToShort(bs, off, ns, 0, count);
		return ns;
	}

	public static int LittleEndianToInt24(byte[] bs, int off) {
		int n = bs[off] & 0xff;
		n |= (bs[++off] & 0xff) << 8;
		n |= (bs[++off] & 0xff) << 16;
		return n;
	}

	public static int LittleEndianToInt(byte[] bs, int off) {
		int n = bs[off] & 0xff;
		n |= (bs[++off] & 0xff) << 8;
		n |= (bs[++off] & 0xff) << 16;
		n |= (sbyte)bs[++off] << 24;
		return n;
	}

	public static int LittleEndianToInt_High(byte[] bs, int off, int len) {
		return LittleEndianToInt_Low(bs, off, len) << ((4 - len) << 3);
	}

	public static int LittleEndianToInt_Low(byte[] bs, int off, int len) {
		//        assert 1 <= len && len <= 4;
		int result = bs[off] & 0xff;
		int pos = 0;
		for (int i = 1; i < len; ++i) {
			pos += 8;
			result |= (bs[off + i] & 0xff) << pos;
		}
		return result;
	}

	public static void LittleEndianToInt(byte[] bs, int off, int[] ns) {
		for (int i = 0; i < ns.Length; ++i) {
			ns[i] = LittleEndianToInt(bs, off);
			off += 4;
		}
	}

	public static void LittleEndianToInt(byte[] bs, int bOff, int[] ns, int nOff, int count) {
		for (int i = 0; i < count; ++i) {
			ns[nOff + i] = LittleEndianToInt(bs, bOff);
			bOff += 4;
		}
	}

	public static int[] LittleEndianToInt(byte[] bs, int off, int count) {
		int[] ns = new int[count];
		LittleEndianToInt(bs, off, ns);
		return ns;
	}

	public static byte[] ShortToLittleEndian(short n) {
		byte[] bs = new byte[2];
		ShortToLittleEndian(n, bs, 0);
		return bs;
	}

	public static void ShortToLittleEndian(short n, byte[] bs, int off) {
		bs[off] = (byte)n;
		bs[++off] = (byte)(n >>> 8);
	}

	public static void ShortToLittleEndian(short[] ns, byte[] bs, int bsOff) {
		for (int i = 0; i < ns.Length; ++i) {
			ShortToLittleEndian(ns[i], bs, bsOff);
			bsOff += 2;
		}
	}

	public static void ShortToLittleEndian(short[] ns, int nsOff, int nsLen, byte[] bs, int bsOff) {
		for (int i = 0; i < nsLen; ++i) {
			ShortToLittleEndian(ns[nsOff + i], bs, bsOff);
			bsOff += 2;
		}
	}

	public static byte[] ShortToLittleEndian(short[] ns) {
		byte[] bs = new byte[ns.Length << 1];
		int bsOff = 0;
		for (int i = 0; i < ns.Length; ++i) {
			ShortToLittleEndian(ns[i], bs, bsOff);
			bsOff += 2;
		}
		return bs;
	}

	public static byte[] ShortToBigEndian(short n) {
		byte[] r = new byte[2];
		ShortToBigEndian(n, r, 0);
		return r;
	}

	public static void ShortToBigEndian(short n, byte[] bs, int off) {
		bs[off] = (byte)(n >>> 8);
		bs[++off] = (byte)n;
	}

	public static byte[] IntToLittleEndian(int n) {
		byte[] bs = new byte[4];
		IntToLittleEndian(n, bs, 0);
		return bs;
	}

	public static void IntToLittleEndian(int n, byte[] bs, int off) {
		bs[off] = (byte)n;
		bs[++off] = (byte)(n >>> 8);
		bs[++off] = (byte)(n >>> 16);
		bs[++off] = (byte)(n >>> 24);
	}

	public static byte[] IntToLittleEndian(int[] ns) {
		byte[] bs = new byte[4 * ns.Length];
		IntToLittleEndian(ns, bs, 0);
		return bs;
	}

	public static void IntToLittleEndian(int[] ns, byte[] bs, int off) {
		for (int i = 0; i < ns.Length; ++i) {
			IntToLittleEndian(ns[i], bs, off);
			off += 4;
		}
	}

	public static void IntToLittleEndian(int[] ns, int nsOff, int nsLen, byte[] bs, int bsOff) {
		for (int i = 0; i < nsLen; ++i) {
			IntToLittleEndian(ns[nsOff + i], bs, bsOff);
			bsOff += 4;
		}
	}

	public static void IntToLittleEndian_High(int n, byte[] bs, int off, int len) {
		IntToLittleEndian_Low(n >> ((4 - len) << 3), bs, off, len);
	}

	public static void IntToLittleEndian_Low(int n, byte[] bs, int off, int len) {
		//        assert 1 <= len && len <= 4;
		bs[off] = (byte)n;
		for (int i = 1; i < len; ++i) {
			n >>>= 8;
			bs[off + i] = (byte)n;
		}
	}

	public static long LittleEndianToLong(byte[] bs, int off) {
		int lo = LittleEndianToInt(bs, off);
		int hi = LittleEndianToInt(bs, off + 4);
		return ((long)(hi & 0xffffffffL) << 32) | (long)(lo & 0xffffffffL);
	}

	public static void LittleEndianToLong(byte[] bs, int off, long[] ns) {
		for (int i = 0; i < ns.Length; ++i) {
			ns[i] = LittleEndianToLong(bs, off);
			off += 8;
		}
	}

	public static void LittleEndianToLong(byte[] bs, int bsOff, long[] ns, int nsOff, int nsLen) {
		for (int i = 0; i < nsLen; ++i) {
			ns[nsOff + i] = LittleEndianToLong(bs, bsOff);
			bsOff += 8;
		}
	}

	public static long[] LittleEndianToLong(byte[] bs, int off, int count) {
		long[] ns = new long[count];
		LittleEndianToLong(bs, off, ns);
		return ns;
	}

	public static long LittleEndianToLong_High(byte[] bs, int off, int len) {
		return LittleEndianToLong_Low(bs, off, len) << ((8 - len) << 3);
	}

	public static long LittleEndianToLong_Low(byte[] bs, int off, int len) {
		//        assert 1 <= len && len <= 8;
		long result = bs[off] & 0xFFL;
		int pos = 0;
		for (int i = 1; i < len; ++i) {
			pos += 8;
			result |= (bs[off + i] & 0xFFL) << pos;
		}
		return result;
	}

	public static byte[] LongToLittleEndian(long n) {
		byte[] bs = new byte[8];
		LongToLittleEndian(n, bs, 0);
		return bs;
	}

	public static void LongToLittleEndian(long n, byte[] bs, int off) {
		IntToLittleEndian((int)(n & 0xffffffffL), bs, off);
		IntToLittleEndian((int)(n >>> 32), bs, off + 4);
	}

	public static byte[] LongToLittleEndian(long[] ns) {
		byte[] bs = new byte[8 * ns.Length];
		LongToLittleEndian(ns, bs, 0);
		return bs;
	}

	public static void LongToLittleEndian(long[] ns, byte[] bs, int off) {
		for (int i = 0; i < ns.Length; ++i) {
			LongToLittleEndian(ns[i], bs, off);
			off += 8;
		}
	}

	public static void LongToLittleEndian(long[] ns, int nsOff, int nsLen, byte[] bs, int bsOff) {
		for (int i = 0; i < nsLen; ++i) {
			LongToLittleEndian(ns[nsOff + i], bs, bsOff);
			bsOff += 8;
		}
	}

	public static void LongToLittleEndian_High(long n, byte[] bs, int off, int len) {
		LongToLittleEndian_Low(n >>> ((8 - len) << 3), bs, off, len);
	}

	public static void LongToLittleEndian_Low(long n, byte[] bs, int off, int len) {
		//        assert 1 <= len && len <= 8;
		bs[off] = (byte)n;
		for (int i = 1; i < len; ++i) {
			n >>>= 8;
			bs[off + i] = (byte)n;
		}
	}
}
