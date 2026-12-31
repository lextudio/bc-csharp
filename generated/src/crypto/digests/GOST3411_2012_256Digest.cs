namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

/// <summary>implementation of GOST R 34.11-2012 256-bit</summary>
public sealed partial class Gost3411_2012_256Digest : Gost3411_2012Digest {
	private static readonly byte[] IV = new byte[] { 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01 };

	public Gost3411_2012_256Digest(CryptoServicePurpose purpose) : base(IV, purpose) {
	}

	public Gost3411_2012_256Digest() : base(IV, CryptoServicePurpose.Any) {
	}

	public Gost3411_2012_256Digest(Gost3411_2012_256Digest other) : base(IV, other.purpose) {
		Reset(other);
	}

	public override string AlgorithmName {
		get {
			return "GOST3411-2012-256";
		}
	}

	public override int GetDigestSize() {
		return 32;
	}

	public override int DoFinal(byte[] @out, int outOff) {
		byte[] result = new byte[64];
		base.DoFinal(result, 0);
		JavaSystem.Arraycopy(result, 32, @out, outOff, 32);
		return 32;
	}

	public override IMemoable Copy() {
		return new Gost3411_2012_256Digest(this);
	}
}
