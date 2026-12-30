namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * DER UTC time object.
 */
public partial class DerUtcTime : Asn1UtcTime {
	internal DerUtcTime(byte[] bytes) : base(bytes) {
	}

	public DerUtcTime(System.DateTime time) : base(Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(Org.BouncyCastle.Sharpen.NetTypes.ToDate(time))) {
		Date time_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(time);
	}

	public DerUtcTime(string time) : base(time) {
	}
}
