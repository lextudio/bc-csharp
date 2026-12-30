namespace Org.BouncyCastle.Math.EC.Rfc8032;

using Org.BouncyCastle.Sharpen;

internal abstract partial class Codec {
	internal static uint Decode16(byte[] bs, int off) {
		int n = bs[off] & 0xFF;
		n |= (bs[++off] & 0xFF) << 8;
		return unchecked((uint)(n));
	}

	internal static uint Decode24(byte[] bs, int off) {
		int n = bs[off] & 0xFF;
		n |= (bs[++off] & 0xFF) << 8;
		n |= (bs[++off] & 0xFF) << 16;
		return unchecked((uint)(n));
	}

	internal static uint Decode32(byte[] bs, int off) {
		int n = bs[off] & 0xFF;
		n |= (bs[++off] & 0xFF) << 8;
		n |= (bs[++off] & 0xFF) << 16;
		n |= (sbyte)bs[++off] << 24;
		return unchecked((uint)(n));
	}

	internal static void Decode32(byte[] bs, int bsOff, uint[] n, int nOff, int nLen) {
		int[] n_ = ((int[])(object)n);
		for (int i = 0; i < nLen; ++i) {
			n_[nOff + i] = unchecked((int)(Decode32(bs, bsOff + i * 4)));
		}
	}

	internal static void Encode24(uint n, byte[] bs, int off) {
		int n_ = unchecked((int)(n));
		bs[off] = (byte)n_;
		bs[++off] = (byte)(n_ >>> 8);
		bs[++off] = (byte)(n_ >>> 16);
	}

	internal static void Encode32(uint n, byte[] bs, int off) {
		int n_ = unchecked((int)(n));
		bs[off] = (byte)n_;
		bs[++off] = (byte)(n_ >>> 8);
		bs[++off] = (byte)(n_ >>> 16);
		bs[++off] = (byte)(n_ >>> 24);
	}

	internal static void Encode32(uint[] n, int nOff, int nLen, byte[] bs, int bsOff) {
		int[] n_ = ((int[])(object)n);
		for (int i = 0; i < nLen; ++i) {
			Encode32(unchecked((uint)(n_[nOff + i])), bs, bsOff + i * 4);
		}
	}

	internal static void Encode56(ulong n, byte[] bs, int off) {
		long n_ = unchecked((long)(n));
		Encode32(unchecked((uint)((int)n_)), bs, off);
		Encode24(unchecked((uint)((int)(n_ >>> 32))), bs, off + 4);
	}
}
