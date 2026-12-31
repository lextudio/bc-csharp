namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// CAKeyUpdAnnContent ::= SEQUENCE {
///          oldWithNew   CMPCertificate, -- old pub signed with new priv
///          newWithOld   CMPCertificate, -- new pub signed with old priv
///          newWithNew   CMPCertificate  -- new pub signed with new priv
///      }
/// </summary>
public partial class CAKeyUpdAnnContent : Asn1Encodable {
	private readonly CmpCertificate oldWithNew;

	private readonly CmpCertificate newWithOld;

	private readonly CmpCertificate newWithNew;

	private CAKeyUpdAnnContent(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("expected sequence size of 3");
		}
		oldWithNew = CmpCertificate.GetInstance(seq.GetObjectAt(0));
		newWithOld = CmpCertificate.GetInstance(seq.GetObjectAt(1));
		newWithNew = CmpCertificate.GetInstance(seq.GetObjectAt(2));
	}

	public CAKeyUpdAnnContent(CmpCertificate oldWithNew, CmpCertificate newWithOld, CmpCertificate newWithNew) {
		this.oldWithNew = oldWithNew;
		this.newWithOld = newWithOld;
		this.newWithNew = newWithNew;
	}

	public static CAKeyUpdAnnContent GetInstance(object o) {
		if (o is CAKeyUpdAnnContent) {
			return (CAKeyUpdAnnContent)o;
		}
		if (o != null) {
			return new CAKeyUpdAnnContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual CmpCertificate OldWithNew {
		get {
			return oldWithNew;
		}
	}

	public virtual CmpCertificate NewWithOld {
		get {
			return newWithOld;
		}
	}

	public virtual CmpCertificate NewWithNew {
		get {
			return newWithNew;
		}
	}

	/// <summary>
	/// <code>
	/// CAKeyUpdAnnContent ::= SEQUENCE {
	///                             oldWithNew   CMPCertificate, -- old pub signed with new priv
	///                             newWithOld   CMPCertificate, -- new pub signed with old priv
	///                             newWithNew   CMPCertificate  -- new pub signed with new priv
	///  }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(oldWithNew);
		v.Add(newWithOld);
		v.Add(newWithNew);
		return new DerSequence(v);
	}
}
