namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/// <summary>the infamous Pfx from PKCS12</summary>
public partial class Pfx : Asn1Encodable, IPkcsObjectIdentifiers {
	private ContentInfo contentInfo;

	private global::Org.BouncyCastle.Asn1.Pkcs.MacData macData = null;

	private Pfx(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		DerInteger version = DerInteger.GetInstance(seq.GetObjectAt(0));
		if (!version.HasValue(3)) {
			throw new System.ArgumentException("wrong version for PFX PDU");
		}
		contentInfo = ContentInfo.GetInstance(seq.GetObjectAt(1));
		if (seq.Count == 3) {
			macData = global::Org.BouncyCastle.Asn1.Pkcs.MacData.GetInstance(seq.GetObjectAt(2));
		}
	}

	public Pfx(ContentInfo contentInfo, global::Org.BouncyCastle.Asn1.Pkcs.MacData macData) {
		this.contentInfo = contentInfo;
		this.macData = macData;
	}

	public static Pfx GetInstance(object obj) {
		if (obj is Pfx) {
			return (Pfx)obj;
		}
		if (obj != null) {
			return new Pfx(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual ContentInfo AuthSafe {
		get {
			return contentInfo;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Pkcs.MacData MacData {
		get {
			return macData;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(DerInteger.Three);
		v.Add(contentInfo);
		if (macData != null) {
			v.Add(macData);
		}
		return new BerSequence(v);
	}
}
