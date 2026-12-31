namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// ProtectedPart ::= SEQUENCE {
///          header    PKIHeader,
///          body      PKIBody
///      }
/// </code>
/// </summary>
public partial class ProtectedPart : Asn1Encodable {
	private readonly PkiHeader header;

	private readonly PkiBody body;

	private ProtectedPart(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		header = PkiHeader.GetInstance(seq.GetObjectAt(0));
		body = PkiBody.GetInstance(seq.GetObjectAt(1));
	}

	public ProtectedPart(PkiHeader header, PkiBody body) {
		this.header = header;
		this.body = body;
	}

	public static ProtectedPart GetInstance(object o) {
		if (o is ProtectedPart) {
			return (ProtectedPart)o;
		}
		if (o != null) {
			return new ProtectedPart(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual PkiHeader Header {
		get {
			return header;
		}
	}

	public virtual PkiBody Body {
		get {
			return body;
		}
	}

	/// <summary>
	/// <code>
	/// ProtectedPart ::= SEQUENCE {
	///                    header    PKIHeader,
	///                    body      PKIBody
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(header, body);
	}
}
