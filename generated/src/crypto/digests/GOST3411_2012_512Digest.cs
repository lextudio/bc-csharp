namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

/// <summary>implementation of GOST R 34.11-2012 512-bit</summary>
public partial class Gost3411_2012_512Digest : Gost3411_2012Digest {
	private static readonly byte[] IV = new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

	public Gost3411_2012_512Digest(CryptoServicePurpose purpose) : base(IV, purpose) {
	}

	public Gost3411_2012_512Digest() : base(IV, CryptoServicePurpose.Any) {
	}

	public Gost3411_2012_512Digest(Gost3411_2012_512Digest other) : base(IV, other.purpose) {
		Reset(other);
	}

	public override string AlgorithmName {
		get {
			return "GOST3411-2012-512";
		}
	}

	public override int GetDigestSize() {
		return 64;
	}

	public override IMemoable Copy() {
		return new Gost3411_2012_512Digest(this);
	}
}
