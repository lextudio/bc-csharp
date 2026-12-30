namespace Org.BouncyCastle.Asn1;

using Sharpen;

/*
 * DER UTC time object.
 */
public partial class DerUtcTime : Asn1UtcTime {
	internal DerUtcTime(byte[] bytes) : base(bytes) {
	}

	public DerUtcTime(System.DateTime time) : base(Sharpen.NetTypes.ToDateTime(Sharpen.NetTypes.ToDate(time))) {
		Date time_ = Sharpen.NetTypes.ToDate(time);
	}

	public DerUtcTime(string time) : base(time) {
	}
}
