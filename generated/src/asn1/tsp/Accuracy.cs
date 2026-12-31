namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

public partial class Accuracy : Asn1Encodable {
	protected const int MinMillis = 1;

	protected const int MaxMillis = 999;

	protected const int MinMicros = 1;

	protected const int MaxMicros = 999;

	public static Accuracy GetInstance(object obj) {
		if (obj is Accuracy) {
			return (Accuracy)obj;
		}
		if (obj != null) {
			return new Accuracy(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static Accuracy GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new Accuracy(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	public static Accuracy GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new Accuracy(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private readonly DerInteger seconds;

	private readonly DerInteger millis;

	private readonly DerInteger micros;

	/// <remarks>Deprecated. Will be removed</remarks>
	protected Accuracy() {
		seconds = null;
		millis = null;
		micros = null;
	}

	private Accuracy(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		if (count < 0 || count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		// seconds INTEGER OPTIONAL
		DerInteger seconds = null;
		if (pos < count) {
			Asn1Encodable element = seq.GetObjectAt(pos);
			if (element is DerInteger) {
				pos++;
				seconds = (DerInteger)element;
			}
		}
		this.seconds = seconds;
		// millis [0] INTEGER (1..999) OPTIONAL
		DerInteger millis = null;
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				millis = DerInteger.GetInstance(tag0, false);
			}
		}
		this.millis = millis;
		// micros [1] INTEGER (1..999) OPTIONAL
		DerInteger micros = null;
		if (pos < count) {
			Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 1);
			if (tag1 != null) {
				pos++;
				micros = DerInteger.GetInstance(tag1, false);
			}
		}
		this.micros = micros;
		if (pos != count) {
			throw new System.ArgumentException("Unexpected elements in sequence");
		}
		Validate();
	}

	public Accuracy(DerInteger seconds, DerInteger millis, DerInteger micros) {
		this.seconds = seconds;
		this.millis = millis;
		this.micros = micros;
		Validate();
	}

	public virtual DerInteger Seconds {
		get {
			return seconds;
		}
	}

	public virtual DerInteger Millis {
		get {
			return millis;
		}
	}

	public virtual DerInteger Micros {
		get {
			return micros;
		}
	}

	/// <summary>
	/// <code>
	/// Accuracy ::= SEQUENCE {
	///             seconds        INTEGER              OPTIONAL,
	///             millis     [0] INTEGER  (1..999)    OPTIONAL,
	///             micros     [1] INTEGER  (1..999)    OPTIONAL
	///             }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (seconds != null) {
			v.Add(seconds);
		}
		if (millis != null) {
			v.Add(new DerTaggedObject(false, 0, millis));
		}
		if (micros != null) {
			v.Add(new DerTaggedObject(false, 1, micros));
		}
		return new DerSequence(v);
	}

	private void Validate() {
		if (millis != null) {
			int millisValue = millis.IntValueExact;
			if (millisValue < MinMillis || millisValue > MaxMillis) {
				throw new System.ArgumentException("Invalid millis field : not in (1..999)");
			}
		}
		if (micros != null) {
			int microsValue = micros.IntValueExact;
			if (microsValue < MinMicros || microsValue > MaxMicros) {
				throw new System.ArgumentException("Invalid micros field : not in (1..999)");
			}
		}
	}
}
