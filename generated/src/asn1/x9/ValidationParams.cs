namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>Diffie-Hellman domain validation parameters.</summary>
/// <remarks>
/// <code>
/// ValidationParams ::= SEQUENCE {
///    seed         BIT STRING,
///    pgenCounter  INTEGER
/// }
/// </code>
/// </remarks>
public partial class ValidationParams : Asn1Encodable {
	private DerBitString seed;

	private DerInteger pgenCounter;

	public static ValidationParams GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static ValidationParams GetInstance(object obj) {
		if (obj is ValidationParams) {
			return (ValidationParams)obj;
		}
		else if (obj != null) {
			return new ValidationParams(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public ValidationParams(byte[] seed, int pgenCounter) {
		if (seed == null) {
			throw new System.ArgumentException("'seed' cannot be null");
		}
		this.seed = new DerBitString(seed);
		this.pgenCounter = DerInteger.ValueOf(pgenCounter);
	}

	public ValidationParams(DerBitString seed, DerInteger pgenCounter) {
		if (seed == null) {
			throw new System.ArgumentException("'seed' cannot be null");
		}
		if (pgenCounter == null) {
			throw new System.ArgumentException("'pgenCounter' cannot be null");
		}
		this.seed = seed;
		this.pgenCounter = pgenCounter;
	}

	private ValidationParams(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.seed = DerBitString.GetInstance(seq.GetObjectAt(0));
		this.pgenCounter = DerInteger.GetInstance(seq.GetObjectAt(1));
	}

	public virtual global::Org.BouncyCastle.Asn1.DerBitString Seed {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToBits(this.seed.Bytes);
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.DerInteger PgenCounter {
		get {
			// TODO Perhaps avoid forcing unsigned interpretation and add guards elsewhere
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.pgenCounter.PositiveValue);
		}
	}

	public virtual DerInteger PgenCounterObject {
		get {
			return pgenCounter;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(seed, pgenCounter);
	}
}
