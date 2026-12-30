namespace Org.BouncyCastle.Internal.Asn1.Misc;

using Org.BouncyCastle.Sharpen;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;

public partial class NetscapeRevocationUrl : DerIA5String {
	public NetscapeRevocationUrl(Asn1ia5String str) : base(str.GetString()) {
	}

	public override string ToString() {
		return "NetscapeRevocationURL: " + this.GetString();
	}
}
