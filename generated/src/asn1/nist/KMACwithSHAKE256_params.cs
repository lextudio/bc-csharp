namespace Org.BouncyCastle.Asn1.Nist;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///   KMACwithSHAKE256-params ::= SEQUENCE {
///      kMACOutputLength     INTEGER DEFAULT 512, -- Output length in bits
///      customizationString  OCTET STRING DEFAULT ''H
///    }
/// </code>
/// </summary>
public partial class KMacWithShake256Params : Asn1Encodable {
	private static readonly byte[] EMPTY_STRING = new byte[0];

	private const int DEF_LENGTH = 512;

	private readonly int outputLength;

	private readonly byte[] customizationString;

	public KMacWithShake256Params(int outputLength) {
		this.outputLength = outputLength;
		this.customizationString = EMPTY_STRING;
	}

	public KMacWithShake256Params(int outputLength, byte[] customizationString) {
		this.outputLength = outputLength;
		this.customizationString = Arrays.Clone(customizationString);
	}

	private KMacWithShake256Params(Asn1Sequence seq) {
		if (seq.Count > 2) {
			throw new System.ArgumentException("sequence size greater than 2");
		}
		if (seq.Count == 2) {
			this.outputLength = DerInteger.GetInstance(seq.GetObjectAt(0)).IntValueExact;
			this.customizationString = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets());
		}
		else if (seq.Count == 1) {
			if (seq.GetObjectAt(0) is DerInteger) {
				this.outputLength = DerInteger.GetInstance(seq.GetObjectAt(0)).IntValueExact;
				this.customizationString = EMPTY_STRING;
			}
			else {
				this.outputLength = DEF_LENGTH;
				this.customizationString = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets());
			}
		}
		else {
			this.outputLength = DEF_LENGTH;
			this.customizationString = EMPTY_STRING;
		}
	}

	public static KMacWithShake256Params GetInstance(object o) {
		if (o is KMacWithShake256Params) {
			return (KMacWithShake256Params)o;
		}
		else if (o != null) {
			return new KMacWithShake256Params(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual int OutputLength {
		get {
			return outputLength;
		}
	}

	public virtual byte[] CustomizationString {
		get {
			return Arrays.Clone(customizationString);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		if (outputLength != DEF_LENGTH) {
			v.Add(DerInteger.ValueOf(outputLength));
		}
		if (customizationString.Length != 0) {
			v.Add(new DerOctetString(CustomizationString));
		}
		return new DerSequence(v);
	}
}
