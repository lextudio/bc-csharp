namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Time = Org.BouncyCastle.Asn1.X509.Time;

/// <summary>
/// CRLStatus ::= SEQUENCE {
/// source       CRLSource,
/// thisUpdate   Time OPTIONAL }
/// </summary>
public partial class CrlStatus : Asn1Encodable {
	private readonly CrlSource source;

	private readonly Time thisUpdate;

	private CrlStatus(Asn1Sequence sequence) {
		if (sequence.Count == 1 || sequence.Count == 2) {
			this.source = CrlSource.GetInstance(sequence.GetObjectAt(0));
			if (sequence.Count == 2) {
				this.thisUpdate = Time.GetInstance(sequence.GetObjectAt(1));
			}
			else {
				this.thisUpdate = null;
			}
		}
		else {
			throw new System.ArgumentException("expected sequence size of 1 or 2, got " + sequence.Count);
		}
	}

	public CrlStatus(CrlSource source, Time thisUpdate) {
		this.source = source;
		this.thisUpdate = thisUpdate;
	}

	public static CrlStatus GetInstance(object o) {
		if (o is CrlStatus) {
			return (CrlStatus)o;
		}
		else if (o != null) {
			return new CrlStatus(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual CrlSource Source {
		get {
			return source;
		}
	}

	public virtual Time ThisUpdate {
		get {
			return thisUpdate;
		}
	}

	/// <remarks>Deprecated. Use <see cref="CrlStatus.ThisUpdate"/> instead.</remarks>
	public virtual Time Time {
		get {
			return thisUpdate;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(source);
		if (thisUpdate != null) {
			v.Add(thisUpdate);
		}
		return new DerSequence(v);
	}
}
