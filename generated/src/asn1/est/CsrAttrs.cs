namespace Org.BouncyCastle.Asn1.Est;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///      CsrAttrs ::= SEQUENCE SIZE (0..MAX) OF AttrOrOID
/// </code>
/// </summary>
public partial class CsrAttrs : Asn1Encodable {
	private readonly AttrOrOid[] attrOrOIDs;

	public static CsrAttrs GetInstance(object obj) {
		if (obj is CsrAttrs) {
			return (CsrAttrs)obj;
		}
		if (obj != null) {
			return new CsrAttrs(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static CsrAttrs GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Construct a CsrAttrs object containing one AttrOrOID.</summary>
	/// <param name="attrOrOID">the AttrOrOID to be contained.</param>
	public CsrAttrs(AttrOrOid attrOrOID) {
		this.attrOrOIDs = new AttrOrOid[] { attrOrOID };
	}

	public CsrAttrs(AttrOrOid[] attrOrOIDs) {
		this.attrOrOIDs = Utils.Clone(attrOrOIDs);
	}

	private CsrAttrs(Asn1Sequence seq) {
		this.attrOrOIDs = new AttrOrOid[seq.Count];
		for (int i = 0; i != seq.Count; i++) {
			attrOrOIDs[i] = AttrOrOid.GetInstance(seq.GetObjectAt(i));
		}
	}

	public virtual AttrOrOid[] AttrOrOIDs {
		get {
			return Utils.Clone(attrOrOIDs);
		}
	}

	public virtual int Size() {
		return attrOrOIDs.Length;
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(attrOrOIDs);
	}
}
