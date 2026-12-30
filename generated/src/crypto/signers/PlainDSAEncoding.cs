namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

public partial class PlainDsaEncoding : IDsaEncoding {
	public static readonly PlainDsaEncoding Instance = new PlainDsaEncoding();

	public virtual byte[] Encode(BigInteger n, BigInteger r, BigInteger s) {
		int valueLength = BigIntegers.GetUnsignedByteLength(n);
		byte[] result = new byte[valueLength * 2];
		EncodeValue(n, r, result, 0, valueLength);
		EncodeValue(n, s, result, valueLength, valueLength);
		return result;
	}

	public virtual BigInteger[] Decode(BigInteger n, byte[] encoding) {
		int valueLength = BigIntegers.GetUnsignedByteLength(n);
		if (encoding.Length != valueLength * 2) {
			throw new System.ArgumentException("Encoding has incorrect length");
		}
		return new BigInteger[] { DecodeValue(n, encoding, 0, valueLength), DecodeValue(n, encoding, valueLength, valueLength) };
	}

	protected virtual BigInteger CheckValue(BigInteger n, BigInteger x) {
		if (x.Signum() < 0 || x.CompareTo(n) >= 0) {
			throw new System.ArgumentException("Value out of range");
		}
		return x;
	}

	protected virtual BigInteger DecodeValue(BigInteger n, byte[] buf, int off, int len) {
		byte[] bs = Arrays.CopyOfRange(buf, off, off + len);
		return CheckValue(n, new BigInteger(1, bs));
	}

	private void EncodeValue(BigInteger n, BigInteger x, byte[] buf, int off, int len) {
		byte[] bs = CheckValue(n, x).ToByteArray();
		int bsOff = JavaMath.Max(0, bs.Length - len);
		int bsLen = bs.Length - bsOff;
		int pos = len - bsLen;
		Arrays.Fill(buf, off, off + pos, unchecked((byte)(0)));
		JavaSystem.Arraycopy(bs, bsOff, buf, off + pos, bsLen);
	}
}
