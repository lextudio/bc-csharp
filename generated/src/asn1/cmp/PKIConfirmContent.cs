namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Null = Org.BouncyCastle.Asn1.Asn1Null;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerNull = Org.BouncyCastle.Asn1.DerNull;

/// <summary>PKIConfirmContent ::= NULL</summary>
public partial class PkiConfirmContent : Asn1Encodable {
	private readonly Asn1Null val;

	private PkiConfirmContent(Asn1Null val) {
		this.val = val;
	}

	public PkiConfirmContent() {
		val = DerNull.Instance;
	}

	public static PkiConfirmContent GetInstance(object o) {
		if (o == null || o is PkiConfirmContent) {
			return (PkiConfirmContent)o;
		}
		if (o is Asn1Null) {
			return new PkiConfirmContent((Asn1Null)o);
		}
		throw new System.ArgumentException("Invalid object: " + o.GetType().GetName());
	}

	/// <summary>
	/// <code>
	/// PKIConfirmContent ::= NULL
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return val;
	}
}
