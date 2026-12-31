namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// GenMsg:    {id-it 20}, RootCaCertValue | &lt; absent &gt;
/// GenRep:    {id-it 18}, RootCaKeyUpdateContent | &lt; absent &gt;
/// </summary>
/// <remarks>
/// <para>
/// RootCaCertValue ::= CMPCertificate
/// </para><para>
/// RootCaKeyUpdateValue ::= RootCaKeyUpdateContent
/// </para><para>
/// RootCaKeyUpdateContent ::= SEQUENCE {
/// newWithNew       CMPCertificate,
/// newWithOld   [0] CMPCertificate OPTIONAL,
/// oldWithNew   [1] CMPCertificate OPTIONAL
/// }</para>
/// </remarks>
public partial class RootCaKeyUpdateContent : Asn1Encodable {
	private readonly CmpCertificate newWithNew;

	private readonly CmpCertificate newWithOld;

	private readonly CmpCertificate oldWithNew;

	public RootCaKeyUpdateContent(CmpCertificate newWithNew, CmpCertificate newWithOld, CmpCertificate oldWithNew) {
		if (newWithNew == null) {
			throw new System.ArgumentNullException(null, "'newWithNew' cannot be null");
		}
		this.newWithNew = newWithNew;
		this.newWithOld = newWithOld;
		this.oldWithNew = oldWithNew;
	}

	private RootCaKeyUpdateContent(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 3) {
			throw new System.ArgumentException("expected sequence of 1 to 3 elements only");
		}
		CmpCertificate newWithNew;
		CmpCertificate newWithOld = null;
		CmpCertificate oldWithNew = null;
		Iterator<Asn1Encodable> encodable = seq.Iterator();
		newWithNew = CmpCertificate.GetInstance(encodable.Next());
		int lastTagNo = -1;
		while (encodable.HasNext()) {
			Asn1TaggedObject ato = Asn1TaggedObject.GetInstance(encodable.Next(), IBerTags.ContextSpecific);
			if (ato.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + ato.TagNo + "] repeated or out of order");
			}
			lastTagNo = ato.TagNo;
			if (ato.HasContextTag(0)) {
				newWithOld = CmpCertificate.GetInstance(ato, true);
			}
			else if (ato.HasContextTag(1)) {
				oldWithNew = CmpCertificate.GetInstance(ato, true);
			}
			else {
				throw new System.ArgumentException("unknown tag: " + ato.TagNo);
			}
		}
		this.newWithNew = newWithNew;
		this.newWithOld = newWithOld;
		this.oldWithNew = oldWithNew;
	}

	public static RootCaKeyUpdateContent GetInstance(object o) {
		if (o is RootCaKeyUpdateContent) {
			return (RootCaKeyUpdateContent)o;
		}
		if (o != null) {
			return new RootCaKeyUpdateContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual CmpCertificate NewWithNew {
		get {
			return newWithNew;
		}
	}

	public virtual CmpCertificate NewWithOld {
		get {
			return newWithOld;
		}
	}

	public virtual CmpCertificate OldWithNew {
		get {
			return oldWithNew;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(newWithNew);
		if (newWithOld != null) {
			v.Add(new DerTaggedObject(true, 0, newWithOld));
		}
		if (oldWithNew != null) {
			v.Add(new DerTaggedObject(true, 1, oldWithNew));
		}
		return new DerSequence(v);
	}
}
