namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;

internal abstract partial class GF {
	internal GF() {
	}

	internal short Gf_iszero(short a) {
		return (short)((a - 1) >> 31);
	}

	protected internal abstract void GFMulPoly(int length, int[] poly, ushort[] @out, ushort[] left, ushort[] right, uint[] temp);

	protected internal abstract void GFSqrPoly(int length, int[] poly, ushort[] @out, ushort[] input, uint[] temp);

	protected internal abstract ushort GFFrac(ushort den, ushort num);

	protected internal abstract ushort GFInv(ushort input);

	protected internal abstract ushort GFMul(ushort left, ushort right);

	protected internal abstract uint GFMulExt(ushort left, ushort right);

	protected internal abstract ushort GFReduce(uint input);

	protected internal abstract ushort GFSq(ushort input);

	protected abstract uint GFSqExt(ushort input);
}
