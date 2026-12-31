namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <remarks>Deprecated. use ValidationParams</remarks>
public partial class DHValidationParms : Asn1Encodable {
	private DerBitString seed;

	private DerInteger pgenCounter;

	public static DHValidationParms GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static DHValidationParms GetInstance(object obj) {
		if (obj is DHValidationParms) {
			return (DHValidationParms)obj;
		}
		else if (obj != null) {
			return new DHValidationParms(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public DHValidationParms(DerBitString seed, DerInteger pgenCounter) {
		if (seed == null) {
			throw new System.ArgumentException("'seed' cannot be null");
		}
		if (pgenCounter == null) {
			throw new System.ArgumentException("'pgenCounter' cannot be null");
		}
		this.seed = seed;
		this.pgenCounter = pgenCounter;
	}

	private DHValidationParms(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.seed = DerBitString.GetInstance(seq.GetObjectAt(0));
		this.pgenCounter = DerInteger.GetInstance(seq.GetObjectAt(1));
	}

	public virtual DerBitString Seed {
		get {
			return this.seed;
		}
	}

	public virtual DerInteger PgenCounter {
		get {
			return this.pgenCounter;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(seed, pgenCounter);
	}
}
