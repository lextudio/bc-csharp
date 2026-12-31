namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// An ASN1 class that encodes to nothing, used in the OER library to deal with the Optional type.
/// </summary>
public partial class Asn1Absent : Asn1Object {
	public static readonly Asn1Absent Instance = new Asn1Absent();

	private Asn1Absent() {
	}

	public override int GetHashCode() {
		return 0;
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return 0;
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
	}

	public override bool Asn1Equals(Asn1Object o) {
		return (object)o == (object)this;
	}
}
