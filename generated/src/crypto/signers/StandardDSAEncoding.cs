namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;

public partial class StandardDsaEncoding : IDsaEncoding {
	public static readonly StandardDsaEncoding Instance = new StandardDsaEncoding();

	public virtual BigInteger[] Decode(BigInteger n, byte[] encoding) {
		Asn1Sequence seq = Asn1Sequence.GetInstance(encoding);
		if (seq.Count == 2) {
			BigInteger r = DecodeValue(n, seq, 0);
			BigInteger s = DecodeValue(n, seq, 1);
			byte[] expectedEncoding = Encode(n, r, s);
			if (Arrays.AreEqual(expectedEncoding, encoding)) {
				return new BigInteger[] { r, s };
			}
		}
		throw new System.ArgumentException("Malformed signature");
	}

	public virtual byte[] Encode(BigInteger n, BigInteger r, BigInteger s) {
		return (new DerSequence(EncodeValue(n, r), EncodeValue(n, s))).GetEncoded(IAsn1Encoding.Der);
	}

	protected virtual BigInteger CheckValue(BigInteger n, BigInteger x) {
		if (x.Signum() < 0 || (null != n && x.CompareTo(n) >= 0)) {
			throw new System.ArgumentException("Value out of range");
		}
		return x;
	}

	protected virtual BigInteger DecodeValue(BigInteger n, Asn1Sequence s, int pos) {
		return CheckValue(n, ((DerInteger)s.GetObjectAt(pos)).Value);
	}

	protected virtual DerInteger EncodeValue(BigInteger n, BigInteger x) {
		return new DerInteger(CheckValue(n, x));
	}
}
