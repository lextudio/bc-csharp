namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

public partial class SubsequentMessage : DerInteger {
	public static readonly SubsequentMessage encrCert = new SubsequentMessage(0);

	public static readonly SubsequentMessage challengeResp = new SubsequentMessage(1);

	private SubsequentMessage(int value) : base(value) {
	}

	public static SubsequentMessage ValueOf(int value) {
		if (value == 0) {
			return encrCert;
		}
		if (value == 1) {
			return challengeResp;
		}
		throw new System.ArgumentException("unknown value: " + value);
	}
}
